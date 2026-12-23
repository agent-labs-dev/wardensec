import { describe, expect, it } from "vitest";
import { BUCKET, keeperId, Ledger, MIN, newKey, type Placed } from "../testing/authority-ledger.js";
import { fold } from "./kernel/fold.js";
import { setupCommitment } from "./kernel/genesis.js";
import type { HubVersion, MailboxObject } from "./kernel/walk.js";
import {
  A17_READBACK_TAG,
  GENESIS_TAG,
  type HubSource,
  type ListedObject,
  type MailboxSource,
  RECOVERY_TAG,
  type ReadOptions,
  readAuthority,
  type TagSource,
} from "./read.js";

// The reader (3.9 steps 2 to 5): lists every version, fetches only what a fold can read, caps a flood before fetching,
// and turns every failure into a loud, fixed answer. Its fake is versioned: LastModified, storage class, ETag, delete
// markers, extra versions and non-conforming keys are all listed.

const K1 = keeperId(1);
const SETUP = setupCommitment("ABCDEFGHIJKLMNOPQRSTUVWX") as string;

interface FakeHub extends HubSource {
  gets: string[];
  lists: number;
}

function listed(v: HubVersion | MailboxObject): ListedObject {
  return {
    key: v.key,
    version_id: v.version_id,
    lm: v.lm,
    size: v.size,
    etag: v.etag,
    storage_class: v.storage_class,
    delete_marker: "delete_marker" in v ? v.delete_marker : false,
  };
}

function fakeHub(
  versions: readonly HubVersion[],
  o: { page?: number; failGet?: Set<string>; failList?: boolean } = {},
) {
  const page = o.page ?? 3;
  const hub: FakeHub = {
    gets: [],
    lists: 0,
    async listVersions(after) {
      await Promise.resolve();
      hub.lists += 1;
      if (o.failList === true) throw new Error("AccessDenied: arn:aws:iam::111122223333:role/x");
      const start = after === null ? 0 : Number(after);
      const slice = versions.slice(start, start + page);
      const next = start + page < versions.length ? String(start + page) : null;
      return { objects: slice.map(listed), next };
    },
    async getObject(key, version_id) {
      await Promise.resolve();
      hub.gets.push(`${key}@${version_id}`);
      if (o.failGet?.has(key) === true) throw new Error("boom");
      const v = versions.find((x) => x.key === key && x.version_id === version_id);
      if (v?.bytes == null) throw new Error("NoSuchVersion");
      return { bytes: v.bytes, retention: { mode: "COMPLIANCE", retain_until_ms: v.lm + 3_660 * 86_400_000 } };
    },
  };
  return hub;
}

function fakeMailbox(objects: readonly MailboxObject[]): MailboxSource {
  return {
    async list(after) {
      await Promise.resolve();
      return after === null ? { objects: objects.map(listed), next: null } : { objects: [], next: null };
    },
    async getObject(key, version_id) {
      await Promise.resolve();
      const o = objects.find((x) => x.key === key && x.version_id === version_id);
      if (o?.bytes == null) throw new Error("gone");
      return { bytes: o.bytes };
    },
  };
}

const tags = (t: Record<string, string> = { [GENESIS_TAG]: SETUP }): TagSource => ({ roleTags: async () => t });

function opts(L: Ledger, over: Partial<ReadOptions> = {}): ReadOptions {
  return {
    hub: fakeHub(L.hub),
    mailbox: fakeMailbox(L.mailbox),
    tags: tags(),
    checkpoint: null,
    bucket: { name: BUCKET, generation: 1 },
    sts_account_id: null,
    trust: { models: [] },
    ...over,
  };
}

function smallLedger(): Ledger {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a]);
  const exp = new Date(L.t + 6 * 86_400_000).toISOString().replace(/\.\d{3}Z$/, "Z");
  L.put(
    "keeper.invite",
    K1,
    { person: { keeper_id: keeperId(2), email_hmac: "b".repeat(64), display: "CD" }, expires: exp },
    { key: a },
  );
  L.put("veto", K1, { ...Ledger.ref(L.head as Placed), reason: "No." }, { key: a, mailbox: true });
  return L;
}

describe("readAuthority", () => {
  it("lists every page, fetches each record once, and folds exactly as the kernel folds the same objects", async () => {
    const L = smallLedger();
    const hub = fakeHub(L.hub, { page: 1 });
    const r = await readAuthority(opts(L, { hub }));
    expect(hub.lists).toBe(L.hub.length);
    expect(hub.gets).toHaveLength(L.hub.length);
    expect(r.report).toMatchObject({ versions: L.hub.length, mailbox: 1, capped: null, unread: [], unfetched: 0 });
    expect(r.input.commitments).toEqual({ genesis: SETUP, recovery: null, a17_readback: null });
    const mine = fold(r.input, L.now());
    const direct = fold(L.input(), L.now());
    expect(mine.head).toEqual(direct.head);
    expect(mine.decisions).toEqual(direct.decisions);
    expect(mine.degraded).toBeNull();
  });

  it("never fetches strays by listing, extra versions or delete markers, and the fold still names them", async () => {
    const L = smallLedger();
    const base = L.hub[1] as HubVersion;
    const extra: HubVersion[] = [
      { ...base, version_id: "later", lm: base.lm + MIN },
      { ...base, version_id: "marker", lm: base.lm + 2 * MIN, delete_marker: true, bytes: null },
      { ...base, key: "notes.txt", version_id: "n1" },
      { ...base, key: "r/000000000040.json", version_id: "m1", etag: '"abc-2"' },
      { ...base, key: "r/000000000041.json", version_id: "g1", storage_class: "GLACIER" },
      { ...base, key: "r/000000000042.json", version_id: "b1", size: 300 * 1024 },
    ];
    const hub = fakeHub([...L.hub, ...extra]);
    const r = await readAuthority(opts(L, { hub }));
    expect(hub.gets.sort()).toEqual(L.hub.map((v) => `${v.key}@${v.version_id}`).sort());
    const s = fold(r.input, L.now());
    expect(s.tampered.map((t) => t.reason).sort()).toEqual(["delete_marker", "extra_version"]);
    expect(s.strays.map((t) => t.reason).sort()).toEqual(["bad_key", "multipart", "storage_class", "too_large"]);
    expect(s.degraded).toBeNull();
  });

  it("an object GetObject cannot return, or returns at another size, is unfetchable: a degraded fold", async () => {
    const L = smallLedger();
    const r = await readAuthority(opts(L, { hub: fakeHub(L.hub, { failGet: new Set([L.hub[1]?.key as string]) }) }));
    expect(r.report.unfetched).toBe(1);
    expect(fold(r.input, L.now()).degraded).toBe("unfetchable");

    const short = L.hub.map((v, i) => (i === 1 ? { ...v, size: v.size + 1 } : v));
    const r2 = await readAuthority(opts(L, { hub: fakeHub(short) }));
    expect(r2.report.unfetched).toBe(1);
    expect(fold(r2.input, L.now()).degraded).toBe("unfetchable");
  });

  it("caps a flood of versions, of mailbox objects or of bytes before fetching anything", async () => {
    const L = smallLedger();
    for (const [over, why] of [
      [{ limits: { max_versions: 1 } }, "versions"],
      [{ limits: { max_mailbox: 0 } }, "mailbox"],
      [{ limits: { max_bytes: 100 } }, "bytes"],
    ] as const) {
      const hub = fakeHub(L.hub);
      const r = await readAuthority(opts(L, { hub, ...over }));
      expect(r.report.capped).toBe(why);
      expect(hub.gets).toEqual([]);
      const s = fold(r.input, L.now());
      expect(s.degraded).toBe("flood");
      expect(s.alarms.map((a) => a.code)).toContain("AUTHORITY_FLOOD");
    }
  });

  it("a listing it cannot take is unread, never an empty ledger; the error text is never kept", async () => {
    const L = smallLedger();
    const r = await readAuthority(opts(L, { hub: fakeHub(L.hub, { failList: true }) }));
    expect(r.input.hub).toBeNull();
    expect(r.report.unread).toEqual(["hub"]);
    expect(JSON.stringify(r.report)).not.toContain("arn:");
    expect(fold(r.input, L.now()).degraded).toBe("unread");
  });

  it("a listing that repeats its own marker stops as unread rather than looping", async () => {
    const L = smallLedger();
    const hub: HubSource = {
      listVersions: async () => ({ objects: [listed(L.hub[0] as HubVersion)], next: "same" }),
      getObject: async () => ({ bytes: new Uint8Array() }),
    };
    const r = await readAuthority(opts(L, { hub }));
    expect(r.input.hub).toBeNull();
    expect(r.report.unread).toContain("hub");
  });

  it("no mailbox configured is an empty mailbox; a mailbox it cannot list is unread", async () => {
    const L = smallLedger();
    expect((await readAuthority(opts(L, { mailbox: null }))).input.mailbox).toEqual([]);
    const broken: MailboxSource = {
      list: async () => {
        await Promise.resolve();
        throw new Error("x");
      },
      getObject: async () => ({ bytes: new Uint8Array() }),
    };
    const r = await readAuthority(opts(L, { mailbox: broken }));
    expect(r.input.mailbox).toBeNull();
    expect(r.report.unread).toEqual(["mailbox"]);
  });

  // This test's subject changed: the reader also carries the A17 readback record from the same role's tags.
  it("reads both commitments and the readback from the role's tags; unreadable tags are 'unread', absent or empty ones null", async () => {
    const L = smallLedger();
    const both = await readAuthority(
      opts(L, {
        tags: tags({ [GENESIS_TAG]: SETUP, [RECOVERY_TAG]: "e".repeat(64), [A17_READBACK_TAG]: "f".repeat(64) }),
      }),
    );
    expect(both.input.commitments).toEqual({ genesis: SETUP, recovery: "e".repeat(64), a17_readback: "f".repeat(64) });
    const empty = await readAuthority(opts(L, { tags: tags({ [GENESIS_TAG]: "", other: "x" }) }));
    expect(empty.input.commitments).toEqual({ genesis: null, recovery: null, a17_readback: null });
    const failed = await readAuthority(
      opts(L, {
        tags: {
          roleTags: async () => {
            await Promise.resolve();
            throw new Error("denied");
          },
        },
      }),
    );
    expect(failed.input.commitments).toEqual({ genesis: "unread", recovery: "unread", a17_readback: "unread" });
    expect(failed.report.unread).toEqual(["tags"]);
    expect(fold(failed.input, L.now()).degraded).toBe("unread");
  });

  it("names records whose retention it can see and is short of ten years COMPLIANCE", async () => {
    const L = smallLedger();
    const base = fakeHub(L.hub);
    const hub: HubSource = {
      listVersions: base.listVersions,
      getObject: async (key, version_id, max) => {
        const got = await base.getObject(key, version_id, max);
        return key.endsWith("01.json") ? { ...got, retention: { mode: "GOVERNANCE", retain_until_ms: 0 } } : got;
      },
    };
    const r = await readAuthority(opts(L, { hub }));
    expect(r.report.retention_short).toEqual([1]);
  });

  it("a checkpoint it cannot read is no checkpoint, said once", async () => {
    const L = smallLedger();
    const r = await readAuthority(
      opts(L, {
        checkpoint: {
          newest: async () => {
            await Promise.resolve();
            throw new Error("x");
          },
        },
      }),
    );
    expect(r.input.checkpoint).toBeNull();
    expect(r.report.unread).toEqual(["checkpoint"]);
  });
});

// the run facts are read beside the bucket, reach the fold input when read, and never fail the read.
describe("readAuthority and the run facts", () => {
  const facts = { first_complete_ms: 5, runs: [{ run_id: "01JA0000000000000000000000", at_ms: 4, critical: false }] };

  it("hands the facts it read to the fold and says so", async () => {
    const r = await readAuthority(opts(smallLedger(), { runs: async () => facts }));
    expect(r.input.run_facts).toEqual(facts);
    expect(r.report.run_facts).toBe("read");
    expect(r.report.unread).toEqual([]);
  });

  it("folds without them, and says they were unread, when they could not be read", async () => {
    for (const runs of [async () => null, () => Promise.reject(new Error("AccessDenied"))]) {
      const r = await readAuthority(opts(smallLedger(), { runs }));
      expect(r.input).not.toHaveProperty("run_facts");
      expect(r.report.run_facts).toBe("unread");
      expect(r.report.unread).toEqual([]);
    }
  });

  it("names nothing about them when this folder reads no run ledger", async () => {
    const r = await readAuthority(opts(smallLedger()));
    expect(r.input).not.toHaveProperty("run_facts");
    expect(r.report).not.toHaveProperty("run_facts");
  });
});
