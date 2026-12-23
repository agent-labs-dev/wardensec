import { randomUUID } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { timedOutOpening } from "./__fixtures__/regional-window.js";
import { AwsCallError } from "./aws-call.js";
import { WindowSettling } from "./deploy-window.js";
import { recoverSerialWindow, recoveryDeadline, type SerialRecoveryAuthority } from "./journal-window-port.js";
import { CLOSE_SIGNED_HORIZON_MS } from "./window-close.js";
import { closeActiveJournal } from "./window-close-writer.js";
import { iamReservation } from "./window-context.js";

async function abandoned() {
  const { close, window, world } = await timedOutOpening();
  const journal = closeActiveJournal(close, true);
  const old = await journal.read();
  if (!old?.state.pending) throw new Error("Missing displaced write");
  const deadline = recoveryDeadline(old);
  const sealEmpty = vi.fn<NonNullable<SerialRecoveryAuthority["sealEmpty"]>>((head) => Promise.resolve(head));
  const recover = () =>
    recoverSerialWindow(window, journal, {
      execution: randomUUID(),
      verify: () => Promise.resolve(),
      terminal: () => Promise.resolve(),
      receipt: () => Promise.reject(new Error("Expected the recovery seal")),
      sealEmpty,
    });
  world.nowMs = deadline + 1000;
  return { close, journal, world, window, old, deadline, recover, sealEmpty };
}

describe("a displaced opening tag that never landed", () => {
  it("retains the signed request horizon when a lease ends before the last send drains", async () => {
    const { old } = await abandoned();
    const { pending, lease } = old.state;
    if (!pending || !lease) throw new Error("missing signed reservation");
    const signed = lease.until - 120_000;
    const late = {
      ...old,
      modified: signed,
      state: { ...old.state, pending: { ...pending, lastSignedAmzDate: signed } },
    };
    expect(CLOSE_SIGNED_HORIZON_MS).toBe(900_000);
    expect(recoveryDeadline(late)).toBe(signed + CLOSE_SIGNED_HORIZON_MS);
  });

  it("clears only the settled reservation and passes its original evidence to the seal", async () => {
    const { close, journal, world, old, deadline, recover, sealEmpty } = await abandoned();
    world.nowMs -= 1000;
    await expect(recover()).rejects.toBeInstanceOf(WindowSettling);
    expect((await journal.read())?.version).toBe(old.version);
    world.nowMs += 1000;
    const writes = vi.spyOn(journal, "replace");
    const cleared = await recover();
    expect(cleared.state).toMatchObject({ phase: "recovery", pending: null, lease: old.state.lease });
    expect(sealEmpty).toHaveBeenCalledWith(
      cleared,
      expect.objectContaining({ version: old.version, state: old.state }),
      deadline,
    );
    const fenced = writes.mock.calls[1]?.[0];
    expect(fenced?.state).toMatchObject({
      previous: old.state.revision,
      revision: cleared.state.previous,
      pending: old.state.pending,
    });
    expect((await close.journal.readVersion(old.version))?.state.pending).toMatchObject({
      action: "tag",
      state: "unknown",
      attempts: 1,
    });
  });

  it.each(["foreign grant", "changed markers", "late inline policy", "unread inventory"])(
    "keeps the reservation on %s",
    async (fault) => {
      const { world, window, old, journal, sealEmpty, recover } = await abandoned();
      if (fault === "foreign grant") world.attached.add("foreign");
      if (fault === "changed markers")
        vi.spyOn(window, "roleTags").mockResolvedValueOnce({ "wardensec:window:orphan:other": "reported" });
      if (fault === "late inline policy")
        vi.spyOn(window, "inlinePolicies").mockResolvedValueOnce([]).mockResolvedValue(["late"]);
      if (fault === "unread inventory")
        vi.spyOn(window, "inlinePolicies").mockResolvedValueOnce([]).mockRejectedValue(new Error("denied"));
      await expect(recover()).rejects.toThrow();
      expect((await journal.read())?.state.pending).toEqual(old.state.pending);
      expect(sealEmpty).not.toHaveBeenCalled();
    },
  );

  it("refuses to clear a new attempt on the recovery fence", async () => {
    const { journal, old, sealEmpty, recover } = await abandoned();
    const replace = journal.replace;
    vi.spyOn(journal, "replace").mockImplementationOnce((head, state) => {
      if (!state.pending) throw new Error("Missing reservation");
      return replace(head, { ...state, pending: { ...state.pending, attempts: 2, state: "submitting" } });
    });
    await expect(recover()).rejects.toThrow(/displaced/);
    expect((await journal.read())?.state.pending).toEqual({ ...old.state.pending, attempts: 2, state: "submitting" });
    expect(sealEmpty).not.toHaveBeenCalled();
  });

  it.each(["timeout", "denied", "before signing"])("records the recovery cleanup outcome on %s", async (fault) => {
    const { window, world, old, journal, recover, sealEmpty } = await abandoned();
    const lease = old.state.lease;
    if (!lease) throw new Error("Missing lease");
    world.tags.set(lease.key, String(lease.until / 1000));
    vi.spyOn(window, "untagRole").mockImplementation(async () => {
      const guard = iamReservation.getStore();
      if (fault !== "before signing")
        await guard?.signed?.(new Date(world.nowMs).toISOString().replace(/[:-]|\.\d{3}/g, ""));
      if (fault === "denied") throw new AwsCallError("iam", "UntagRole", "AccessDenied", 403);
      throw new Error("timeout");
    });
    await expect(recover()).rejects.toThrow(fault === "denied" ? /AccessDenied/ : /timeout/);
    const pending = (await journal.read())?.state.pending;
    if (fault === "timeout") {
      expect(pending).toMatchObject({ action: "untag", state: "unknown", attempts: 1, lastSignedAmzDate: world.nowMs });
      world.tags.delete(lease.key);
      world.nowMs += 16 * 60_000;
      expect((await recover()).state.pending).toBeNull();
    } else {
      expect(pending).toBeNull();
      expect(sealEmpty).not.toHaveBeenCalled();
    }
  });

  it("keeps a displaced write while a submitted stack claim lacks terminal evidence", async () => {
    const { journal, old, world, sealEmpty, recover } = await abandoned();
    const claim = {
      id: randomUUID(),
      target: "a".repeat(64),
      request: "b".repeat(64),
      arn: null,
      state: "unknown" as const,
    };
    const held = await journal.replace(old, { ...old.state, phase: "recovery", claims: [claim] });
    world.nowMs = recoveryDeadline(held) + 1000;
    await expect(recover()).rejects.toThrow(/displaced/);
    expect((await journal.read())?.state.pending).toEqual(old.state.pending);
    expect(sealEmpty).not.toHaveBeenCalled();
  });
});
