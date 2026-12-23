import { describe, expect, it } from "vitest";
import { WindowWorld } from "./__fixtures__/deploy-window.js";
import {
  closeWindow,
  detachFrozenOrphans,
  fuseDocumentText,
  fusePolicyArn,
  openWindow,
  WINDOW_CLOSURE_SETTLEMENT_MS,
  windowPolicySets,
} from "./deploy-window.js";
import { journalWindowPort } from "./journal-window-port.js";
import { type WindowJournalStore, windowJournal } from "./window-journal.js";

function store(serverNow = Date.now) {
  let object: { body: Buffer; versionId: string; etag: string; lastModified: Date } | null = null;
  let sequence = 0;
  const put = (body: Uint8Array) => {
    const versionId = String(++sequence);
    object = { lastModified: new Date(serverNow()), body: Buffer.from(body), versionId, etag: `"${versionId}"` };
    return { ok: true as const, ...object };
  };
  const io: WindowJournalStore = {
    getObject: async () => object,
    putObjectIfAbsent: async (_b, _k, body) => (object ? { ok: false } : put(body)),
    putObjectIfMatch: async (_b, _k, body, etag) => (etag === object?.etag ? put(body) : { ok: false }),
  };
  return windowJournal(io, "wardensec-release-111122223333-abcd2345");
}

describe("the deploy window journal", () => {
  it("rejects an oversized legacy IAM tag before reserving or sending it", async () => {
    const world = new WindowWorld();
    const journal = store();
    await journal.initialize();
    const before = await journal.read();
    const port = journalWindowPort(world.port(), journal);
    await expect(port.tagRole({ marker: "a".repeat(257) })).rejects.toThrow("256-character limit");
    expect(await journal.read()).toEqual(before);
    expect(world.calls).toEqual([]);
  });

  it("persists the send before IAM and keeps an unanswered write across another actor's reads", async () => {
    const journal = store();
    await journal.initialize();
    const write = { actor: "one", action: "attach" as const, target: "policy-1", at: 1 };
    await expect(
      journal.write(write, async () => {
        expect((await journal.read())?.state.pending).toEqual(write);
        throw new Error("response lost");
      }),
    ).rejects.toThrow("response lost");
    let released = false;
    await expect(
      journal.confirmedEmpty(
        () => 1000000,
        async () => true,
        () => {
          released = true;
          return Promise.resolve();
        },
        "second",
        "lease",
      ),
    ).rejects.toThrow("cannot authorize release");
    expect(released).toBe(false);
  });

  it("clears a definitely refused IAM send without treating a missing reply as a refusal", async () => {
    const journal = store();
    await journal.initialize();
    const denied = { service: "iam", code: "AccessDenied", httpStatus: 403, attempts: 1 };
    const write = { actor: "admin", action: "detach" as const, target: "one", at: 5 };
    await expect(journal.write(write, () => Promise.reject(denied))).rejects.toEqual(denied);
    expect((await journal.read())?.state.pending).toBeNull();
    await expect(journal.write(write, () => Promise.reject({ ...denied, attempts: 2 }))).rejects.toMatchObject({
      attempts: 2,
    });
    expect((await journal.read())?.state.pending).toEqual(write);
  });

  it("accepts a lost close-tag response only for the same actor, exact receipt and positive role read", async () => {
    const j = store();
    await j.initialize();
    const key = "wardensec:window:proof:1234567890abcdef";
    await expect(
      j.write({ action: "tag", target: key, actor: "sender", at: 123 }, () =>
        Promise.reject(new Error("lost response")),
      ),
    ).rejects.toThrow("lost response");
    expect(await j.confirmClosedReceipt("rival", key, () => Promise.resolve(true))).toBe(false);
    expect(await j.confirmClosedReceipt("sender", key, () => Promise.resolve(false))).toBe(false);
    expect((await j.read())?.state.pending?.target).toBe(key);
    expect(await j.confirmClosedReceipt("sender", key, () => Promise.resolve(true))).toBe(true);
    expect((await j.read())?.state.pending).toBeNull();
  });
  it("requires two complete empty reads separated by one minute after the latest send", async () => {
    const world = new WindowWorld();
    const journal = store(() => world.nowMs);
    await journal.initialize();
    const window = journalWindowPort(world.port(), journal);
    const lease = "wardensec:window:admin:0000000000000001";
    await window.tagRole({ [lease]: String(Math.floor(world.nowMs / 1000)) });
    const close = () => window.untagRole([lease]);
    await expect(close()).rejects.toThrow("settling");
    world.nowMs += WINDOW_CLOSURE_SETTLEMENT_MS - 1;
    await expect(close()).rejects.toThrow("settling");
    expect(world.tags.has(lease)).toBe(true);
    world.nowMs += 1;
    await close();
    expect(world.tags.has(lease)).toBe(false);
  });

  it("requires one server minute between conditional samples across skewed closers", async () => {
    let server = 1_800_000_000_000;
    const journal = store(() => server);
    await journal.initialize();
    let released = false;
    const close = (skew: number) =>
      journal.confirmedEmpty(
        () => server + skew,
        async () => true,
        () => {
          released = true;
          return Promise.resolve();
        },
        String(skew),
        "lease",
      );
    await expect(close(-300_000)).rejects.toThrow("settling");
    const firstVersion = (await journal.read())?.version;
    server += WINDOW_CLOSURE_SETTLEMENT_MS / 2;
    await expect(close(300_000)).rejects.toThrow("settling");
    expect((await journal.read())?.version).not.toBe(firstVersion);
    server += WINDOW_CLOSURE_SETTLEMENT_MS / 2 - 1;
    await expect(close(300_000)).rejects.toThrow("settling");
    expect(released).toBe(false);
    server++;
    await close(-300_000);
    expect(released).toBe(true);
  });

  it("dates the second empty read by a write made before it, so a pause after the read cannot shorten the wait", async () => {
    let server = 1_800_000_000_000;
    const journal = store(() => server);
    await journal.initialize();
    const reads: number[] = [];
    let released = false;
    const close = (pause: number) =>
      journal.confirmedEmpty(
        () => server,
        () => {
          reads.push(server);
          // The read is answered, then the closer stalls before its next journal write.
          server += pause;
          return Promise.resolve(true);
        },
        () => {
          released = true;
          return Promise.resolve();
        },
        "closer",
        "lease",
      );
    await expect(close(0)).rejects.toThrow("settling");
    server += WINDOW_CLOSURE_SETTLEMENT_MS - 1;
    await expect(close(WINDOW_CLOSURE_SETTLEMENT_MS)).rejects.toThrow("settling");
    expect(released).toBe(false);
    expect((reads[1] as number) - (reads[0] as number)).toBe(WINDOW_CLOSURE_SETTLEMENT_MS - 1);
    // Server time really did move on during the stall: a fresh read dated after it releases.
    await close(0);
    expect(released).toBe(true);
    expect((reads[2] as number) - (reads[0] as number)).toBeGreaterThanOrEqual(WINDOW_CLOSURE_SETTLEMENT_MS);
  });

  it("keeps settlement evidence without restoring grants for a finished opener", async () => {
    const w = new WindowWorld();
    const journal = store(() => w.nowMs);
    await journal.initialize();
    const port = journalWindowPort(w.port(), journal);
    for (let i = 0; i < 2; i++) {
      const opened = await openWindow(port, "retire");
      if (!opened.ok) throw new Error(opened.detail);
      const closed = await closeWindow(port, opened.lease, { settled: true });
      expect(closed.settlingUntil).toBe(w.nowMs + WINDOW_CLOSURE_SETTLEMENT_MS);
      expect(w.tags.get(opened.lease.key)).toMatch(/:settling:confirmed$/);
      expect(w.attached.size).toBe(0);
    }
    w.nowMs += WINDOW_CLOSURE_SETTLEMENT_MS;
    await closeWindow(port, null);
    expect(w.leases()).toEqual([]);
    expect(w.attached.size).toBe(0);
  });
  it("does not recreate an absent journal during a normal deployment write", async () => {
    let writes = 0;
    const denied = () => {
      writes++;
      return Promise.resolve({ ok: false as const });
    };
    const journal = windowJournal(
      { getObject: () => Promise.resolve(null), putObjectIfAbsent: denied, putObjectIfMatch: denied },
      "wardensec-release-111122223333-abcd2345",
    );
    await expect(
      journal.write({ actor: "session", action: "attach", target: "policy", at: 1 }, denied),
    ).rejects.toThrow("missing");
    expect(writes).toBe(0);
  });

  it("reuses exactly one frozen version on restart and refuses later window writes", async () => {
    const journal = store();
    const nonce = "9676ed5d-7b75-420b-8e47-11ad7bb8a20c";
    expect(await journal.freeze(nonce, await journal.read(), "a".repeat(64))).toEqual(
      await journal.freeze(nonce, await journal.read(), "a".repeat(64)),
    );
    const world = new WindowWorld();
    const port = journalWindowPort(world.port(), journal);
    await expect(port.attachPolicy(world.policyArns[0] as string)).rejects.toThrow("frozen");
    expect(world.calls).toEqual([]);
    // The fuse's deadline writes are the one deliberate exception: they only ever add a Deny the strict reader
    // judges before any grant attaches, so they pass a frozen journal that refuses every grant write.
    await port.fuse.setDocument?.(
      fusePolicyArn(world.policyArns, "eks"),
      fuseDocumentText(Math.floor(world.nowMs / 1000) + 3600),
    );
    expect(world.calls.some((c) => c.startsWith("CreatePolicyVersion"))).toBe(true);
  });

  it("judges a sweep's lease expiry by S3's time where the shared journal takes writes, not the host's clock", async () => {
    for (const liveOnServer of [true, false]) {
      const world = new WindowWorld();
      const server = world.nowMs;
      const journal = store(() => server);
      await journal.initialize();
      const lease = "wardensec:window:admin:00000000000000aa";
      const names = windowPolicySets(world.policyArns).eks.map((arn) => arn.slice(arn.lastIndexOf("/") + 1));
      world.tags.set(lease, String(Math.floor(server / 1000) + (liveOnServer ? 60 : -60)));
      world.tags.set(
        lease.replace(":admin:", ":targets:admin:"),
        [`arn:aws:iam::${world.account}:role/Wardensec-Deploy`, ...names].join(" "),
      );
      const arn = world.policyArns[0] as string;
      world.attached.add(arn);
      // The host's clock disagrees with S3's by ten minutes, in the direction that would flip the answer.
      world.nowMs = server + (liveOnServer ? 10 : -10) * 60_000;
      const pages: string[] = [];
      const detached = await detachFrozenOrphans(journalWindowPort(world.port(), journal), (arns) => {
        pages.push(...arns);
        return Promise.resolve();
      });
      expect(detached, String(liveOnServer)).toBe(!liveOnServer);
      expect(world.attached.has(arn), String(liveOnServer)).toBe(liveOnServer);
      expect(pages, String(liveOnServer)).toEqual(liveOnServer ? [] : [arn]);
    }
  });

  it("a late-visible grant is detached and paged on the next frozen sweep", async () => {
    const world = new WindowWorld();
    const pages: string[] = [];
    const sweep = () =>
      detachFrozenOrphans(world.port(), (arns) => {
        pages.push(...arns);
        return Promise.resolve();
      });
    await sweep();
    for (const arn of world.policyArns) {
      world.attached.add(arn);
      await sweep();
      expect(world.attached.size).toBe(0);
    }
    await sweep();
    expect(pages).toEqual(world.policyArns);
  });
});
