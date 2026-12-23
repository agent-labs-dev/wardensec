import { describe, expect, it } from "vitest";
import { WindowWorld } from "./__fixtures__/deploy-window.js";
import { journalSdk } from "./__fixtures__/window-journal-sdk.js";
import { AWS_SDK_CLIENTS, type AwsActionPair, AwsCallError, runtimeAwsCaller } from "./aws-call.js";
import { reconcileRecordedCloudFormationRequest } from "./cfn-reconciliation.js";
import {
  closeWindow,
  GRANT_PROPAGATION_MS,
  HELD_CAP_MS,
  MAX_WINDOW_TAGS,
  markerKey,
  markerValue,
  type OperationRef,
  openWindow,
  RenewalRefused,
  renewIfDue,
  renewLease,
  verifiedWindowCall,
  verifyWindowClose,
  WINDOW_ACTIONS,
  WINDOW_CLOSURE_SETTLEMENT_MS,
  type WindowOpened,
  type WindowPort,
} from "./deploy-window.js";
import { callerWindowPort, type HeldWindow, openHeldWindow } from "./deploy-window-caller.js";
import { journalWindowPort } from "./journal-window-port.js";
import { guardedRemovalWindow } from "./removal-evidence.js";
import { type WindowJournalStore, windowJournal } from "./window-journal.js";
import { sharedAdministratorWindow } from "./window-journal-caller.js";

// The session-held window (administrator door only): renewal can never resurrect a lease, one lease serves
// consecutive operations under their own markers, and the one final close keeps the full settle.

const REGION = "eu-central-1";
const A: OperationRef = { region: REGION, stack: "wardensec-hub", token: "wardensec-00000000000000a1" };
const B: OperationRef = { region: REGION, stack: "wardensec-address", token: "wardensec-00000000000000b2" };
const s = (ms: number) => Math.floor(ms / 1000);
const noSleep = () => Promise.resolve();

function heldOf(opened: Awaited<ReturnType<typeof openHeldWindow>>): HeldWindow {
  if (!opened.ok) throw new Error(opened.detail);
  return opened.held;
}

function leaseOf(opened: WindowOpened) {
  if (!opened.ok) throw new Error(opened.detail);
  return opened.lease;
}

/** The shared journal over one versioned object, server-dated by the world's clock, as in window-journal.test.ts. */
function journalOf(world: WindowWorld, onPut?: () => void) {
  let object: { body: Buffer; versionId: string; etag: string; lastModified: Date } | null = null;
  let sequence = 0;
  const put = (body: Uint8Array) => {
    onPut?.();
    const versionId = String(++sequence);
    object = { lastModified: new Date(world.nowMs), body: Buffer.from(body), versionId, etag: `"${versionId}"` };
    return { ok: true as const, ...object };
  };
  const io: WindowJournalStore = {
    getObject: async () => object,
    putObjectIfAbsent: async (_b, _k, body) => (object ? { ok: false } : put(body)),
    putObjectIfMatch: async (_b, _k, body, etag) => (etag === object?.etag ? put(body) : { ok: false }),
  };
  return windowJournal(io, "wardensec-release-111122223333-abcd2345");
}

async function journalPort(world: WindowWorld): Promise<WindowPort> {
  const journal = journalOf(world);
  await journal.initialize();
  return journalWindowPort(world.port(), journal);
}

/** One settled operation: the stack runs, then reads terminal; the wait answers settled with the stack's name. */
function settledOp(world: WindowWorld, ref: OperationRef) {
  return {
    start: () => {
      world.stack(ref.region, ref.stack, "UPDATE_IN_PROGRESS");
      return Promise.resolve();
    },
    wait: () => {
      world.stack(ref.region, ref.stack, "UPDATE_COMPLETE");
      return Promise.resolve({ value: ref.stack, settled: true });
    },
  };
}

describe("T1: a handoff is not a release", () => {
  it("two operations under one held lease: no detach, no untag, no settle between them; both markers at the close", async () => {
    const world = new WindowWorld();
    const held = heldOf(await openHeldWindow(world.port()));
    const openedAt = world.calls.length;
    const one = settledOp(world, A);
    expect(await held.operate(A, one.start, one.wait, noSleep)).toEqual({ state: "settled", value: A.stack });
    const between = world.calls.slice(openedAt);
    expect(between.some((c) => c.startsWith("DetachRolePolicy"))).toBe(false);
    expect(between.some((c) => c.startsWith("UntagRole"))).toBe(false);
    expect(world.leases()).toEqual([held.lease.key]);
    expect(world.open()).toBe(true);
    const two = settledOp(world, B);
    expect(await held.operate(B, two.start, two.wait, noSleep)).toEqual({ state: "settled", value: B.stack });
    expect(world.calls.slice(openedAt).some((c) => c.startsWith("DetachRolePolicy"))).toBe(false);
    expect(world.markers()).toEqual([markerKey(A), markerKey(B)].sort());
    expect(world.tags.get(markerKey(A))).toBe(markerValue(A));
    expect(held.lease.ownMarkers?.get(markerKey(B))).toBe(markerValue(B));
    expect(await held.finish()).toEqual({ state: "released" });
    expect(world.attached.size).toBe(0);
    expect(world.leases()).toEqual([]);
    expect(world.markers()).toEqual([]);
    expect(held.lease.ownMarkers?.size).toBe(0);
  });

  it("keeps a held marker on a denied replay of an unresolved send", async () => {
    const world = new WindowWorld();
    const port = world.port();
    const held = heldOf(await openHeldWindow(port));
    const denied = new AwsCallError("cloudformation", "ExecuteChangeSet", "AccessDenied", 403);
    const result = await held.operate(
      A,
      () =>
        reconcileRecordedCloudFormationRequest({
          operation: "ExecuteChangeSet",
          target: A.stack,
          read: () => Promise.resolve({ notPresent: true }),
          sleep: port.sleep,
          replay: {
            operation: "ExecuteChangeSet",
            authorize: () => Promise.resolve(true),
            sendSavedRequest: () => Promise.reject(denied),
          },
        }),
      () => {
        throw new Error("The outcome is not ready to watch.");
      },
      noSleep,
    );
    expect(result).toMatchObject({ state: "retained", error: { code: "CFN_OUTCOME_UNKNOWN", cause: denied } });
    expect(await held.finish()).toEqual({ state: "held", own: true });
    expect(world.tags.get(markerKey(A))).toBe(markerValue(A));
  });

  it("an ambiguous start stops the run held: finish closes nothing over it", async () => {
    const world = new WindowWorld();
    world.op(A.region, A.stack, null);
    const held = heldOf(await openHeldWindow(world.port()));
    const lost = new AwsCallError("cloudformation", "ExecuteChangeSet", "Timeout", null);
    const out = await held.operate(
      A,
      () => Promise.reject(lost),
      () => Promise.resolve({ value: "never", settled: true }),
      noSleep,
    );
    expect(out.state).toBe("retained");
    expect(held.retained).toBe(true);
    const before = world.calls.length;
    expect(await held.finish()).toEqual({ state: "held", own: true });
    expect(world.calls.slice(before).some((c) => c.startsWith("DetachRolePolicy"))).toBe(false);
    expect(world.open()).toBe(true);
    expect(world.tags.get(markerKey(A))).toBe(markerValue(A));
    expect(world.leases()).toEqual([held.lease.key]);
  });
});

describe("T2: the final release is unchanged", () => {
  it("detaches and reads back at once, refuses release before the settle, releases every accumulated marker at it", async () => {
    const world = new WindowWorld();
    const port = await journalPort(world);
    const held = heldOf(await openHeldWindow(port));
    for (const ref of [A, B]) {
      const op = settledOp(world, ref);
      expect((await held.operate(ref, op.start, op.wait, noSleep)).state).toBe("settled");
    }
    const finished = await held.finish();
    expect(finished.state).toBe("settling");
    if (finished.state === "settling") expect(finished.settlingUntil).toBe(world.nowMs + WINDOW_CLOSURE_SETTLEMENT_MS);
    // The grant is off and read back, but nothing is released: the lease reads settling and both markers stay.
    expect(world.attached.size).toBe(0);
    expect(world.tags.get(held.lease.key)).toMatch(/:settling:confirmed$/);
    expect(world.markers()).toEqual([markerKey(A), markerKey(B)].sort());
    world.nowMs += WINDOW_CLOSURE_SETTLEMENT_MS - 1;
    await closeWindow(port, null);
    expect(world.leases()).toEqual([held.lease.key]);
    expect(world.markers()).toEqual([markerKey(A), markerKey(B)].sort());
    world.nowMs += 2;
    await closeWindow(port, null);
    expect(world.leases()).toEqual([]);
    expect(world.markers()).toEqual([]);
    expect(world.attached.size).toBe(0);
  });
});

describe("T3: own markers are tracked by key and expected value", () => {
  it("an own marker whose stack still runs holds the final close", async () => {
    const world = new WindowWorld();
    const held = heldOf(await openHeldWindow(world.port()));
    const out = await held.operate(
      A,
      () => {
        world.stack(A.region, A.stack, "UPDATE_IN_PROGRESS");
        return Promise.resolve();
      },
      () => Promise.resolve({ value: "watching", settled: false }),
      noSleep,
    );
    expect(out.state).toBe("failed");
    await held.finish();
    expect(world.open()).toBe(true);
    expect(world.tags.get(markerKey(A))).toBe(markerValue(A));
  });

  it("an own key carrying another session's token for a running operation is theirs: held, untouched, never detached under", async () => {
    const world = new WindowWorld();
    const held = heldOf(await openHeldWindow(world.port()));
    const op = settledOp(world, A);
    await held.operate(A, op.start, op.wait, noSleep);
    const theirs: OperationRef = { region: A.region, stack: A.stack, token: "wardensec-00000000000000c3" };
    world.tags.set(markerKey(A), markerValue(theirs));
    world.op(A.region, A.stack, theirs.token);
    world.stack(A.region, A.stack, "UPDATE_IN_PROGRESS");
    const before = world.calls.length;
    expect(await held.finish()).toEqual({ state: "held", own: false });
    expect(world.calls.slice(before).some((c) => c.startsWith("DetachRolePolicy"))).toBe(false);
    expect(world.open()).toBe(true);
    expect(world.tags.get(markerKey(A))).toBe(markerValue(theirs));
    // Forward pin of verifyWindowClose (a held door lease carries no closure proof): the verified close names
    // the concurrent operation instead of taking the marker for its own.
    world.stack(A.region, A.stack, "UPDATE_COMPLETE");
    const proof = { key: "wardensec:window:proof:0000000000000009", roleId: "AROA00000000000000009" };
    held.lease.closure = proof;
    const port: WindowPort = {
      ...world.port(),
      closure: {
        pending: () => Promise.resolve(null),
        begin: () => Promise.resolve(proof.roleId),
        read: () => Promise.resolve({}),
        forget: () => undefined,
      },
    };
    world.stack(A.region, A.stack, "UPDATE_IN_PROGRESS");
    const verdict = await verifyWindowClose(port, held.lease, true);
    expect(verdict).toContain("another deploy window or operation was observed");
    expect(world.tags.get(markerKey(A))).toBe(markerValue(theirs));
  });

  // Forward pin of verifyWindowClose, as above: no held path reaches it with a closure proof today.
  it("only our own accumulated markers at a verified close are not read as another operation", async () => {
    const world = new WindowWorld();
    const held = heldOf(await openHeldWindow(world.port()));
    for (const ref of [A, B]) {
      const op = settledOp(world, ref);
      await held.operate(ref, op.start, op.wait, noSleep);
    }
    const proof = { key: "wardensec:window:proof:0000000000000009", roleId: "AROA00000000000000009" };
    held.lease.closure = proof;
    world.tags.set(proof.key, "open");
    const port: WindowPort = {
      ...world.port(),
      closure: {
        pending: () => Promise.resolve(null),
        begin: () => Promise.resolve(proof.roleId),
        read: () => Promise.resolve({}),
        forget: () => undefined,
      },
    };
    expect(await verifyWindowClose(port, held.lease, true)).toBeNull();
    expect(world.markers()).toEqual([]);
    expect(world.attached.size).toBe(0);
  });

  it("an unread earlier marked stack holds the final close", async () => {
    const world = new WindowWorld();
    const held = heldOf(await openHeldWindow(world.port()));
    for (const ref of [A, B]) {
      const op = settledOp(world, ref);
      await held.operate(ref, op.start, op.wait, noSleep);
    }
    world.stack(A.region, A.stack, "throttled");
    await held.finish();
    expect(world.open()).toBe(true);
    expect(world.tags.get(markerKey(A))).toBe(markerValue(A));
    expect(world.tags.get(markerKey(B))).toBe(markerValue(B));
  });
});

const recordKeyOf = (leaseKey: string) => leaseKey.replace("wardensec:window:", "wardensec:window:targets:");

describe("T4: a renewal never resurrects", () => {
  /** A held operation whose process slept past the TTL while the bell detached and left the release settling. */
  async function sleptThroughBell() {
    const world = new WindowWorld();
    const port = await journalPort(world);
    const held = heldOf(await openHeldWindow(port));
    let bellAt = 0;
    const out = await held.operate(
      A,
      () => {
        world.stack(A.region, A.stack, "UPDATE_IN_PROGRESS");
        return Promise.resolve();
      },
      async (sleep) => {
        world.stack(A.region, A.stack, "UPDATE_COMPLETE");
        world.nowMs += 25 * 60_000;
        await closeWindow(port, null);
        bellAt = world.calls.length;
        await sleep(60_000);
        return { value: "unreached", settled: true };
      },
      (ms) => {
        world.nowMs += ms;
        return Promise.resolve();
      },
    );
    return { world, port, held, out, bellAt };
  }

  it("waking after the bell detached and left the release settling: no renewal, no attach, no call, run held", async () => {
    const { world, port, held, out, bellAt } = await sleptThroughBell();
    expect(out).toMatchObject({ state: "retained", error: { reason: "expired" } });
    expect(world.attached.size).toBe(0);
    const after = world.calls.slice(bellAt);
    expect(after.some((c) => c.startsWith("AttachRolePolicy"))).toBe(false);
    expect(after.some((c) => c.startsWith("TagRole") && c.includes(held.lease.key))).toBe(false);
    expect(world.tags.get(held.lease.key)).toBe(String(held.lease.expires));
    let sent = false;
    await expect(
      verifiedWindowCall(
        port,
        held.lease,
        () => {
          sent = true;
          return Promise.resolve();
        },
        () => false,
      ),
    ).rejects.toThrow();
    expect(sent).toBe(false);
    expect(world.tags.get(markerKey(A))).toBe(markerValue(A));
  });

  it("with the bell's release completed, no orphan lease tag is rewritten", async () => {
    const { world, port, held } = await sleptThroughBell();
    world.nowMs += WINDOW_CLOSURE_SETTLEMENT_MS;
    await closeWindow(port, null);
    expect(world.tags.has(held.lease.key)).toBe(false);
    const tagsBefore = world.calls.filter((c) => c.startsWith("TagRole")).length;
    // The wake-up refusal already failed this lease's verification; every later renewal refuses on that, first.
    await expect(renewLease(port, held.lease)).rejects.toMatchObject({ reason: "failed" });
    expect(world.calls.filter((c) => c.startsWith("TagRole")).length).toBe(tagsBefore);
    expect(world.tags.has(held.lease.key)).toBe(false);
  });

  it("the prepare re-read refuses a changed lease value and a missing record, writing nothing", async () => {
    for (const tamper of ["settling", "no-record"] as const) {
      const world = new WindowWorld();
      const journal = journalOf(world);
      await journal.initialize();
      const port = journalWindowPort(world.port(), journal);
      const lease = leaseOf(await openWindow(port, "admin", A));
      lease.held = true;
      if (tamper === "settling") world.tags.set(lease.key, `${lease.expires}:${world.nowMs}:settling:confirmed`);
      else world.tags.delete(recordKeyOf(lease.key));
      const kept = world.tags.get(lease.key);
      await expect(renewLease(port, lease)).rejects.toMatchObject({ reason: "changed" });
      expect(lease.verificationFailure).toContain("changed before the renewal");
      expect(world.tags.get(lease.key)).toBe(kept);
      expect((await journal.read())?.state.pending).toBeNull();
    }
  });

  it("an uncertain lease is never renewed, and an expired one only ever by a full open", async () => {
    const world = new WindowWorld();
    const lease = leaseOf(await openWindow(world.port(), "admin", A));
    lease.attachmentUncertain = true;
    const before = world.calls.length;
    await expect(renewLease(world.port(), lease)).rejects.toBeInstanceOf(RenewalRefused);
    expect(world.calls.slice(before)).toEqual([]);
  });

  it("refuses a marker when the journal reservation reaches the handoff deadline", async () => {
    const world = new WindowWorld();
    const raw = world.port();
    const held = heldOf(await openHeldWindow(raw));
    for (let i = 0; i < 5; i++) {
      world.nowMs += 10 * 60_000;
      await renewLease(raw, held.lease);
    }
    world.nowMs = held.lease.openedMs + HELD_CAP_MS - 1;
    const port = {
      ...raw,
      tagRole: (tags: Record<string, string>, prepare?: () => Promise<void>) => {
        world.nowMs++;
        return raw.tagRole(tags, prepare);
      },
    };
    await expect(renewLease(port, held.lease, B)).rejects.toMatchObject({ reason: "cap" });
    expect(world.tags.has(markerKey(B))).toBe(false);
    expect(await held.finish()).toEqual({ state: "released" });
  });

  it("a running operation can renew through its overrun but the next dispatch needs its estimate and close reserve", async () => {
    const world = new WindowWorld();
    const port = world.port();
    const held = heldOf(await openHeldWindow(port));
    const lease = held.lease;
    for (let i = 0; i < 5; i++) {
      world.nowMs += 10 * 60_000;
      await renewLease(port, lease);
    }
    world.nowMs = lease.openedMs + HELD_CAP_MS - 1000;
    await renewLease(port, lease, A);
    lease.dispatchDeadline = () => lease.openedMs + HELD_CAP_MS - 16 * 60_000;
    let started = false;
    const out = await held.operate(
      B,
      () => {
        started = true;
        return Promise.resolve();
      },
      () => Promise.resolve({ value: "never", settled: true }),
      noSleep,
    );
    expect(out).toMatchObject({ state: "failed", error: { reason: "cap" } });
    expect(started).toBe(false);
    expect(world.tags.has(markerKey(B))).toBe(false);
    expect(lease.verificationFailure).toBeUndefined();
    world.nowMs = lease.openedMs + HELD_CAP_MS + 1000;
    await renewLease(port, lease);
    expect(lease.expires).toBe(s(world.nowMs) + 1200);
    world.stack(A.region, A.stack, "UPDATE_COMPLETE");
    await held.finish();
    expect(world.attached.size).toBe(0);
    expect(world.leases()).toEqual([]);
  });
});

describe("T5: a second session during the hold", () => {
  it("its open and close detach nothing under our live lease, and the bell's close is a no-op", async () => {
    const world = new WindowWorld();
    const port = world.port();
    const held = heldOf(await openHeldWindow(port));
    const op = settledOp(world, A);
    await held.operate(A, op.start, op.wait, noSleep);
    const other = leaseOf(await openWindow(port, "admin", B));
    world.stack(B.region, B.stack, "UPDATE_COMPLETE");
    const before = world.calls.length;
    await closeWindow(port, other, { settled: true });
    await closeWindow(port, null);
    expect(world.calls.slice(before).some((c) => c.startsWith("DetachRolePolicy"))).toBe(false);
    expect(world.open()).toBe(true);
    expect(world.tags.get(held.lease.key)).toBe(String(held.lease.expires));
    expect(world.tags.get(markerKey(A))).toBe(markerValue(A));
    expect(world.tags.has("wardensec:window:idle")).toBe(false);
  });

  it("its late detach is fail-closed for us: re-attach from our own record, or stop with the marker kept", async () => {
    const world = new WindowWorld();
    const port = world.port();
    const held = heldOf(await openHeldWindow(port));
    const op = settledOp(world, A);
    await held.operate(A, op.start, op.wait, noSleep);
    world.attached.clear();
    let sent = 0;
    await verifiedWindowCall(
      port,
      held.lease,
      () => Promise.resolve(sent++),
      () => false,
    );
    expect(sent).toBe(1);
    expect(world.open()).toBe(true);
    world.tags.delete(recordKeyOf(held.lease.key));
    await expect(
      verifiedWindowCall(
        port,
        held.lease,
        () => Promise.resolve(sent++),
        () => false,
      ),
    ).rejects.toThrow();
    expect(sent).toBe(1);
    expect(held.lease.verificationFailure).toContain("marker was retained");
    expect(world.tags.get(markerKey(A))).toBe(markerValue(A));
  });

  it("our final close never releases under its live lease", async () => {
    const world = new WindowWorld();
    const port = world.port();
    const held = heldOf(await openHeldWindow(port));
    const op = settledOp(world, A);
    await held.operate(A, op.start, op.wait, noSleep);
    const other = leaseOf(await openWindow(port, "admin"));
    const before = world.calls.length;
    await held.finish();
    expect(world.calls.slice(before).some((c) => c.startsWith("DetachRolePolicy"))).toBe(false);
    expect(world.open()).toBe(true);
    expect(world.tags.get(other.key)).toBe(String(other.expires));
    expect(world.tags.get(markerKey(A))).toBe(markerValue(A));
    expect(world.tags.has(recordKeyOf(held.lease.key))).toBe(true);
  });

  it("our final close never detaches under an unresolved lease, nor one from a clock ahead of ours", async () => {
    const plain = new WindowWorld();
    const heldPlain = heldOf(await openHeldWindow(plain.port()));
    const opA = settledOp(plain, A);
    await heldPlain.operate(A, opA.start, opA.wait, noSleep);
    plain.tags.set("wardensec:window:admin:ffffffffffffffff", `${s(plain.nowMs) + 600}:${plain.nowMs}:attach:intent`);
    const beforePlain = plain.calls.length;
    await heldPlain.finish();
    expect(plain.calls.slice(beforePlain).some((c) => c.startsWith("DetachRolePolicy"))).toBe(false);
    expect(plain.open()).toBe(true);

    const world = new WindowWorld();
    const port = await journalPort(world);
    const held = heldOf(await openHeldWindow(port));
    const op = settledOp(world, A);
    await held.operate(A, op.start, op.wait, noSleep);
    world.tags.set("wardensec:window:admin:eeeeeeeeeeeeeeee", String(s(world.nowMs) + 7200));
    const report = await closeWindow(port, held.lease, { settled: true });
    expect(report.detachFailed).toBe(true);
    expect(world.open()).toBe(true);
    expect(world.tags.get(markerKey(A))).toBe(markerValue(A));
    expect(world.tags.get(held.lease.key)).toBe(String(held.lease.expires));
  });
});

describe("operate's classification of a failed start, and the holder's guards", () => {
  const startError = (code: string, httpStatus: number | null, attempts = 1) =>
    new AwsCallError("cloudformation", "ExecuteChangeSet", code, httpStatus, undefined, null, null, {
      attempts,
      elapsedMs: 0,
    });
  const neverWait = () => Promise.resolve({ value: "never", settled: true });

  it.each([
    ["Timeout", 400, 1],
    ["InternalError", 500, 1],
    ["ServiceUnavailable", 503, 1],
    ["NetworkingError", null, 1],
    ["ValidationError", 400, 8],
  ] as const)(
    "an ambiguous start (%s, %s, %s attempts) is retained with lease and marker kept",
    async (code, status, attempts) => {
      const world = new WindowWorld();
      world.op(A.region, A.stack, null);
      world.stack(A.region, A.stack, "UPDATE_IN_PROGRESS");
      const held = heldOf(await openHeldWindow(world.port()));
      const out = await held.operate(A, () => Promise.reject(startError(code, status, attempts)), neverWait, noSleep);
      expect(out).toMatchObject({ state: "retained", started: true, ambiguous: true });
      expect(await held.finish()).toEqual({ state: "held", own: true });
      expect(world.open()).toBe(true);
      expect(world.tags.get(markerKey(A))).toBe(markerValue(A));
      expect(world.leases()).toEqual([held.lease.key]);
    },
  );

  it.each([
    ["ValidationError", 400],
    ["AccessDenied", 403],
  ] as const)(
    "a definite refusal (%s, %s) is failed, and the final close releases marker and lease",
    async (code, status) => {
      const world = new WindowWorld();
      const held = heldOf(await openHeldWindow(world.port()));
      const out = await held.operate(A, () => Promise.reject(startError(code, status)), neverWait, noSleep);
      expect(out.state).toBe("failed");
      expect(await held.finish()).toEqual({ state: "released" });
      expect(world.attached.size).toBe(0);
      expect(world.markers()).toEqual([]);
      expect(world.leases()).toEqual([]);
    },
  );

  it("operate after retained and after finish starts nothing and writes nothing; mark refuses in both states", async () => {
    const world = new WindowWorld();
    world.op(A.region, A.stack, null);
    const held = heldOf(await openHeldWindow(world.port()));
    await held.operate(A, () => Promise.reject(startError("Timeout", null)), neverWait, noSleep);
    let calls = world.calls.length;
    let starts = 0;
    const again = await held.operate(
      B,
      () => {
        starts++;
        return Promise.resolve();
      },
      neverWait,
      noSleep,
    );
    expect(again.state).toBe("retained");
    expect(starts).toBe(0);
    expect(world.calls.length).toBe(calls);
    await expect(held.mark(B)).rejects.toThrow("retained");
    expect(world.calls.length).toBe(calls);

    const doneWorld = new WindowWorld();
    const done = heldOf(await openHeldWindow(doneWorld.port()));
    const op = settledOp(doneWorld, A);
    await done.operate(A, op.start, op.wait, noSleep);
    await done.finish();
    calls = doneWorld.calls.length;
    const after = await done.operate(B, () => Promise.resolve(), neverWait, noSleep);
    expect(after.state).toBe("failed");
    await expect(done.mark(B)).rejects.toThrow("already finished");
    expect(doneWorld.calls.length).toBe(calls);
    expect(doneWorld.tags.has(done.lease.key)).toBe(false);
  });

  it("a handoff at the window-tag bound ends the segment instead of writing, and finish still detaches", async () => {
    const world = new WindowWorld();
    for (let i = 0; i < MAX_WINDOW_TAGS - 3; i++) {
      const ref: OperationRef = {
        region: REGION,
        stack: `wardensec-other-${i}`,
        token: `wardensec-${i.toString(16).padStart(16, "0")}`,
      };
      world.stack(ref.region, ref.stack, "UPDATE_COMPLETE");
      world.tags.set(markerKey(ref), markerValue(ref));
    }
    const foreign = new Map(world.tags);
    const held = heldOf(await openHeldWindow(world.port()));
    const one = settledOp(world, A);
    expect((await held.operate(A, one.start, one.wait, noSleep)).state).toBe("settled");
    let started = false;
    const out = await held.operate(
      B,
      () => {
        started = true;
        return Promise.resolve();
      },
      neverWait,
      noSleep,
    );
    expect(out).toMatchObject({ state: "failed", error: { reason: "cap" }, started: false });
    expect(started).toBe(false);
    expect(world.tags.has(markerKey(B))).toBe(false);
    expect(await held.finish()).toMatchObject({ state: "failed", detail: expect.stringContaining("Operation marker") });
    expect(world.attached.size).toBe(0);
    for (const [key, value] of foreign) expect(world.tags.get(key)).toBe(value);
  });

  it("the held open reserves its marker's tag: at the bound it refuses busy, where a plain open still fits", async () => {
    const world = new WindowWorld();
    for (let i = 0; i < MAX_WINDOW_TAGS - 2; i++) {
      const ref: OperationRef = {
        region: REGION,
        stack: `wardensec-filled-${i}`,
        token: `wardensec-${i.toString(16).padStart(16, "0")}`,
      };
      world.tags.set(markerKey(ref), markerValue(ref));
    }
    expect(await openHeldWindow(world.port())).toMatchObject({ ok: false, code: "GATE_DEPLOY_WINDOW_BUSY" });
    expect((await openWindow(world.port(), "admin")).ok).toBe(true);
  });

  it("a lease written after a settling prune is born with its full TTL, and a gate lease is timed at its open", async () => {
    const world = new WindowWorld();
    const journal = journalOf(world);
    await journal.initialize();
    const port = journalWindowPort(world.port(), journal, true);
    world.tags.set("wardensec:window:admin:00000000000000aa", String(s(world.nowMs) - 60));
    const lease = leaseOf(await openWindow(port, "admin"));
    // Full at its write; the open then spends only its grants' IAM propagation time.
    expect(lease.expires - s(world.nowMs)).toBeGreaterThanOrEqual(1200 - 15 - GRANT_PROPAGATION_MS / 1000);
    lease.held = true;
    world.nowMs += 5 * 60_000;
    await renewIfDue(port, lease);
    expect(lease.expires).toBe(s(world.nowMs) + 1200);

    const gateWorld = new WindowWorld();
    const atOpen = gateWorld.nowMs;
    const gateLease = leaseOf(await openWindow(gateWorld.port(), "gate"));
    expect(gateLease.openedMs).toBe(atOpen);
  });

  it("a lease a close released or handed off can never be renewed again", async () => {
    const world = new WindowWorld();
    const lease = leaseOf(await openWindow(world.port(), "admin", A));
    world.stack(A.region, A.stack, "UPDATE_COMPLETE");
    await closeWindow(world.port(), lease, { settled: true });
    const before = world.calls.length;
    await expect(renewLease(world.port(), lease)).rejects.toBeInstanceOf(RenewalRefused);
    expect(world.calls.slice(before)).toEqual([]);
    expect(world.tags.has(lease.key)).toBe(false);
  });
});

describe("the held re-read under skew, detach and a settling release", () => {
  it("a bell four minutes ahead closed first: the held renewal refuses, writes no tag, re-attaches nothing", async () => {
    const world = new WindowWorld();
    const journal = journalOf(world);
    await journal.initialize();
    const port = journalWindowPort(world.port(), journal);
    const bell = journalWindowPort({ ...world.port(), now: () => world.nowMs + 240_000 }, journal);
    const held = heldOf(await openHeldWindow(port));
    let bellAt = 0;
    const out = await held.operate(
      A,
      () => {
        world.stack(A.region, A.stack, "UPDATE_IN_PROGRESS");
        return Promise.resolve();
      },
      async (sleep) => {
        world.stack(A.region, A.stack, "UPDATE_COMPLETE");
        world.nowMs = held.lease.expires * 1000 - 180_000;
        await closeWindow(bell, null);
        bellAt = world.calls.length;
        await sleep(60_000);
        return { value: "unreached", settled: true };
      },
      (ms) => {
        world.nowMs += ms;
        return Promise.resolve();
      },
    );
    expect(out).toMatchObject({ state: "retained", error: { reason: "expired" } });
    expect(world.calls.slice(bellAt).some((c) => c.startsWith("AttachRolePolicy"))).toBe(false);
    expect(world.calls.slice(bellAt).some((c) => c.startsWith("TagRole"))).toBe(false);
    expect(world.attached.size).toBe(0);
    expect(world.tags.get(markerKey(A))).toBe(markerValue(A));
  });

  it("a closer's detach with tags and record intact is seen by the attached check", async () => {
    const world = new WindowWorld();
    const port = await journalPort(world);
    const held = heldOf(await openHeldWindow(port));
    const op = settledOp(world, A);
    await held.operate(A, op.start, op.wait, noSleep);
    world.attached.clear();
    const kept = world.tags.get(held.lease.key);
    await expect(renewLease(port, held.lease)).rejects.toMatchObject({ reason: "changed" });
    expect(world.tags.get(held.lease.key)).toBe(kept);
    expect(world.attached.size).toBe(0);
  });

  it("a closer's settling release in the reserved snapshot refuses even with the grant read back attached", async () => {
    const world = new WindowWorld();
    const journal = journalOf(world);
    await journal.initialize();
    const port = journalWindowPort(world.port(), journal);
    // A bell far ahead of the host clock detaches and takes its first settle sample while the host lease reads fresh.
    const bell = journalWindowPort({ ...world.port(), now: () => world.nowMs + 25 * 60_000 }, journal);
    const held = heldOf(await openHeldWindow(port));
    const op = settledOp(world, A);
    await held.operate(A, op.start, op.wait, noSleep);
    await closeWindow(bell, null);
    for (const arn of world.policyArns) world.attached.add(arn);
    const kept = world.tags.get(held.lease.key);
    await expect(renewLease(port, held.lease)).rejects.toMatchObject({ reason: "changed" });
    expect(world.tags.get(held.lease.key)).toBe(kept);
    expect((await journal.read())?.state.pending).toBeNull();
  });

  it("each record clause refuses on its own: an incomplete record, and a complete one missing its removal token", async () => {
    const subsetWorld = new WindowWorld();
    const subsetPort = await journalPort(subsetWorld);
    const subsetLease = { ...leaseOf(await openWindow(subsetPort, "admin", A)), policies: undefined, held: true };
    subsetWorld.tags.set(
      recordKeyOf(subsetLease.key),
      `arn:aws:iam::${subsetWorld.account}:role/Wardensec-Deploy Wardensec-Deploy-1 Wardensec-Deploy-2`,
    );
    await expect(renewLease(subsetPort, subsetLease)).rejects.toMatchObject({ reason: "changed" });

    const world = new WindowWorld();
    const journal = journalOf(world);
    await journal.initialize();
    const removalToken = `wardensec-remove-${"a".repeat(24)}`;
    const port = journalWindowPort({ ...world.port(), removalToken }, journal);
    const lease = leaseOf(await openWindow(port, "admin", A));
    lease.held = true;
    const complete = world.tags.get(recordKeyOf(lease.key)) ?? "";
    expect(complete.endsWith(`@${removalToken}`)).toBe(true);
    world.tags.set(recordKeyOf(lease.key), complete.slice(0, -1 - removalToken.length));
    await expect(renewLease(port, lease)).rejects.toMatchObject({ reason: "changed" });
    expect((await journal.read())?.state.pending).toBeNull();
  });

  it("time passing inside the reservation is caught by the re-read's expiry clause", async () => {
    const world = new WindowWorld();
    let armed = false;
    const journal = journalOf(world, () => {
      if (armed) {
        armed = false;
        world.nowMs += 200_000;
      }
    });
    await journal.initialize();
    const port = journalWindowPort(world.port(), journal);
    const held = heldOf(await openHeldWindow(port));
    world.nowMs = held.lease.expires * 1000 - 400_000;
    armed = true;
    const kept = world.tags.get(held.lease.key);
    await expect(renewLease(port, held.lease)).rejects.toMatchObject({ reason: "changed" });
    expect(world.tags.get(held.lease.key)).toBe(kept);
    expect((await journal.read())?.state.pending).toBeNull();
  });
});

describe("T10: existing callers renew exactly as they did, on their actual calls", () => {
  it("a held open, two operations and the final close make only WINDOW_ACTIONS calls", async () => {
    const world = new WindowWorld();
    const port = await journalPort(world);
    const held = heldOf(await openHeldWindow(port));
    for (const ref of [A, B]) {
      const op = settledOp(world, ref);
      await held.operate(ref, op.start, op.wait, noSleep);
    }
    await held.finish();
    const allowed = new Set(WINDOW_ACTIONS.map(([service, action]) => `${service}:${action}`));
    const used = new Set(
      world.calls.map((call) => {
        const action = call.split(" ")[0] ?? "";
        const service = action.startsWith("DescribeStack") ? "cloudformation" : "iam";
        return `${service}:${action}`;
      }),
    );
    for (const call of used) expect(allowed.has(call), call).toBe(true);
    expect(used.has("iam:TagRole")).toBe(true);
    expect(used.has("iam:DetachRolePolicy")).toBe(true);
  });

  it("a gate lease is under neither cap nor re-read: past sixty minutes, and over a changed tag, it renews as before", async () => {
    const world = new WindowWorld();
    const port = await journalPort(world);
    const lease = leaseOf(await openWindow(port, "gate"));
    for (let i = 0; i < 5; i++) {
      world.nowMs += 12 * 60_000 + 1;
      await renewLease(port, lease);
    }
    expect(world.nowMs).toBeGreaterThan(lease.openedMs + HELD_CAP_MS);
    await renewLease(port, lease, A);
    expect(lease.marker).toEqual(A);
    world.tags.set(lease.key, `${lease.expires}:${world.nowMs}:settling:confirmed`);
    await renewLease(port, lease);
    expect(world.tags.get(lease.key)).toBe(String(lease.expires));
    expect(lease.verificationFailure).toBeUndefined();
  });

  it("retire's renewal runs its guard first: with the decommission window ended it throws and writes no tag", async () => {
    const world = new WindowWorld();
    const journal = journalOf(world);
    await journal.initialize();
    let ended = false;
    let guardCalls = 0;
    const win = guardedRemovalWindow(journalWindowPort(world.port(), journal), () => {
      guardCalls++;
      return ended ? Promise.reject(new Error("the signed decommission window has ended")) : Promise.resolve();
    });
    const lease = leaseOf(await openWindow(win, "retire", A));
    lease.held = true;
    ended = true;
    const kept = world.tags.get(lease.key);
    const callsBefore = world.calls.length;
    const guardBefore = guardCalls;
    world.nowMs += 6 * 60_000;
    await expect(renewIfDue(win, lease)).rejects.toThrow("decommission window has ended");
    expect(guardCalls).toBeGreaterThan(guardBefore);
    expect(world.tags.get(lease.key)).toBe(kept);
    expect(world.calls.slice(callsBefore).some((c) => c.startsWith("TagRole"))).toBe(false);
  });

  it("a renewal through the administrator door's own port runs the re-read and refuses a changed lease value", async () => {
    const world = new WindowWorld();
    const routes: Record<string, (input: Record<string, unknown>) => unknown> = journalSdk(world, REGION, "abcd2345");
    const byPkg = new Map<string, { service: string; spec: { pkg: string; client: string } }>(
      Object.entries(AWS_SDK_CLIENTS).map(([service, spec]) => [spec.pkg, { service, spec }]),
    );
    const loader = (pkg: string): Promise<unknown> => {
      const hit = byPkg.get(pkg);
      if (hit === undefined) return Promise.reject(new Error(pkg));
      const { service, spec } = hit;
      class Client {
        send(cmd: { action: string; input: Record<string, unknown> }): Promise<unknown> {
          const route = routes[`${service}:${cmd.action}`];
          if (route === undefined)
            return Promise.reject(Object.assign(new Error("AccessDenied"), { name: "AccessDenied" }));
          try {
            return Promise.resolve(route(cmd.input));
          } catch (e) {
            return Promise.reject(e);
          }
        }
      }
      return Promise.resolve(
        new Proxy({} as Record<string, unknown>, {
          get(_t, name) {
            if (name === spec.client) return Client;
            if (typeof name === "string" && name.endsWith("Command")) {
              const action = name.slice(0, -"Command".length);
              return class {
                readonly action = action;
                constructor(readonly input: Record<string, unknown>) {}
              };
            }
            return undefined;
          },
        }),
      );
    };
    const allow = [
      ...WINDOW_ACTIONS,
      ["s3", "GetObject"],
      ["s3", "PutObject"],
    ] as const satisfies readonly AwsActionPair[];
    const aws = runtimeAwsCaller({ sleep: () => Promise.resolve(), region: REGION, allow, loader });
    const raw = callerWindowPort({
      aws,
      partition: "aws",
      account: world.account,
      now: () => world.nowMs,
      sleep: (ms) => {
        world.nowMs += ms;
        return Promise.resolve();
      },
    });
    const door = sharedAdministratorWindow(raw, aws, world.account, "aws", REGION);
    const held = heldOf(await openHeldWindow(door));
    world.tags.set(held.lease.key, `${held.lease.expires}:${world.nowMs}:settling:confirmed`);
    const kept = world.tags.get(held.lease.key);
    await expect(renewLease(door, held.lease)).rejects.toMatchObject({ reason: "changed" });
    expect(world.tags.get(held.lease.key)).toBe(kept);
  });
});

it("keeps an unreadable marker from authorizing handoff", async () => {
  const world = new WindowWorld();
  const held = heldOf(await openHeldWindow(world.port()));
  world.tags.set(markerKey(B), "");
  expect((await held.finish()).state).toBe("failed");
  expect(world.attached.size).toBeGreaterThan(0);
});

it.each(["inline", "managed"])("blocks release on a late %s grant", async (kind) => {
  const world = new WindowWorld();
  const journal = journalOf(world);
  await journal.initialize();
  const raw = world.port();
  const port = journalWindowPort(
    {
      ...raw,
      sleep: async (ms) => {
        await raw.sleep(ms);
        if (ms >= WINDOW_CLOSURE_SETTLEMENT_MS) (kind === "inline" ? world.inline : world.attached).add("unexpected");
      },
    },
    journal,
    true,
  );
  const held = heldOf(await openHeldWindow(port));
  expect((await held.finish()).state).toBe("failed");
  expect(world.tags.has(held.lease.key)).toBe(true);
});

it.each([
  ["shared", "first"],
  ["shared", "second"],
  ["local", "first"],
  ["local", "second"],
])("retains a replacement marker at %s settlement on the %s read", async (mode, read) => {
  const world = new WindowWorld();
  const raw = world.port();
  const replacement = { ...A, token: B.token };
  const replace = () => {
    world.tags.set(markerKey(A), markerValue(replacement));
    world.stack(A.region, A.stack, "UPDATE_IN_PROGRESS");
    world.op(A.region, A.stack, replacement.token);
  };
  let settlementSleeps = 0;
  const base = {
    ...raw,
    roleTags: () => {
      if (read === "first" && !world.attached.size && world.tags.has(markerKey(A))) replace();
      return raw.roleTags();
    },
    sleep: async (ms: number) => {
      await raw.sleep(ms);
      if (ms >= WINDOW_CLOSURE_SETTLEMENT_MS) {
        settlementSleeps++;
        if (read === "second") replace();
      }
    },
  };
  const journal = journalOf(world);
  await journal.initialize();
  const port = mode === "shared" ? journalWindowPort(base, journal, true) : { ...base, recordWrite: () => undefined };
  const held = heldOf(await openHeldWindow(port));
  const op = settledOp(world, A);
  expect((await held.operate(A, op.start, op.wait, noSleep)).state).toBe("settled");
  expect(await held.finish()).toMatchObject({ state: "failed", detail: expect.stringContaining(markerKey(A)) });
  expect(world.tags.get(markerKey(A))).toBe(markerValue(replacement));
  expect(settlementSleeps).toBe(read === "first" ? 0 : 1);
});

it("identifies an unmarked successor by key, opener and expiry", async () => {
  const world = new WindowWorld();
  const port = world.port();
  const held = heldOf(await openHeldWindow(port));
  const successor = leaseOf(await openWindow(port, "gate"));
  expect(world.markers()).toEqual([]);
  expect(await held.finish()).toEqual({
    state: "handed_off",
    key: successor.key,
    opener: successor.opener,
    expires: successor.expires,
  });
});

it.each(["retirement", "scheduled"] as const)(
  "%s close releases unchanged keys and preserves a marker replaced during settlement",
  async (closer) => {
    const w = new WindowWorld();
    const raw = w.port();
    const journal = journalOf(w);
    await journal.initialize();
    const original = { ...A, token: "first-create" };
    const replacement = { ...A, token: "next-create" };
    const key = markerKey(original);
    const port = journalWindowPort(
      {
        ...raw,
        sleep: async (ms) => {
          await raw.sleep(ms);
          if (ms >= WINDOW_CLOSURE_SETTLEMENT_MS) w.tags.set(key, markerValue(replacement));
        },
      },
      journal,
      true,
    );
    const lease = leaseOf(await openWindow(port, "retire", B));
    w.tags.set(key, markerValue(original));
    w.stack(A.region, A.stack, "CREATE_COMPLETE");
    w.stack(B.region, B.stack, "DELETE_COMPLETE");
    if (closer === "scheduled") w.nowMs = (lease.expires + 301) * 1000;
    await closeWindow(port, closer === "scheduled" ? null : lease, { settled: true });
    expect(Object.fromEntries(w.tags)).toEqual({ [key]: markerValue(replacement) });
    expect(w.attached.size).toBe(0);
  },
);

it("ends scheduled settlement without an IAM send when its only marker changed", async () => {
  const w = new WindowWorld();
  const raw = w.port();
  const journal = journalOf(w);
  await journal.initialize();
  const key = markerKey(A);
  const replacement = markerValue({ ...A, token: B.token });
  w.tags.set(key, markerValue(A));
  w.stack(A.region, A.stack, "UPDATE_COMPLETE");
  const port = journalWindowPort(
    {
      ...raw,
      sleep: async (ms) => {
        await raw.sleep(ms);
        w.tags.set(key, replacement);
      },
    },
    journal,
    true,
  );
  await closeWindow(port, null);
  expect(w.tags.get(key)).toBe(replacement);
  expect(w.calls.filter((c) => c.startsWith("UntagRole"))).toEqual([]);
  const receipt = await journal.read();
  expect(receipt?.state.pending).toBeNull();
  expect(receipt?.state.serverSample).toBeUndefined();
});
