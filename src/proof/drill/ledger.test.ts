import { describe, expect, it, vi } from "vitest";
import type { Json } from "../../authority/kernel/strictjson.js";
import { entryHash } from "../../verifier/ledger.js";
import { drill } from "./__fixtures__/drill-runs.js";
import { defendEntryOf, readDefendLedger } from "./ledger.js";
import { measure } from "./measure.js";
import { DrillRefused } from "./refusals.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// Defend's ledger is read by the verifier's own entry reader and chain check: an entry edited, re-hashed with a reason
// the verifier does not know, or missing from the chain makes the whole ledger unread, and the drill measures nothing.

type Entry = Record<string, Json>;
const copy = (xs: readonly unknown[]): Entry[] => JSON.parse(JSON.stringify(xs)) as Entry[];
const all = (chain: Entry[]) => readDefendLedger({ read_at: "2026-12-01T00:00:00Z", items: chain }, 0, 9e15);

describe("Defend's ledger as the drill reads it", () => {
  it("reads a sealed chain whole", async () => {
    const d = await drill({ defend: "on", act: { hold: { "role-02": "budget" } } });
    const r = all(copy(d.w.chain));
    expect(r.read_at).not.toBeNull();
    if (r.read_at !== null) expect(r.items.find((e) => e.kind === "held_firing")?.hold).toBe("budget");
  });

  it("reads an edited entry as unread: its hash no longer holds", async () => {
    const d = await drill({ defend: "on" });
    const chain = copy(d.w.chain);
    const fired = chain.find((e) => e.kind === "standing_fired") as Entry;
    fired.expires_at = "2099-01-01T00:00:00Z";
    expect(all(chain)).toMatchObject({ read_at: null, unread: expect.stringMatching(/entry\.hash/) });
  });

  it("reads a held reason the verifier does not know as unread, even with its hash made good", async () => {
    const d = await drill({ defend: "on", act: { hold: { "role-02": "budget" } } });
    const chain = copy(d.w.chain);
    const i = chain.findIndex((e) => e.kind === "held_firing");
    const held = chain[i] as Entry;
    held.hold = "the account id is 111122223333";
    held.hash = entryHash(held);
    // The next entry's link is made good too, so only the reason is wrong.
    for (let k = i + 1; k < chain.length; k++) {
      const e = chain[k] as Entry;
      e.prev_hash = (chain[k - 1] as Entry).hash as string;
      e.hash = entryHash(e);
    }
    expect(all(chain)).toMatchObject({ read_at: null, unread: expect.stringMatching(/entry\.hold/) });
  });

  it("reads a chain with an entry missing as unread", async () => {
    const d = await drill({ defend: "on" });
    const chain = copy(d.w.chain);
    chain.splice(3, 1);
    expect(all(chain).read_at).toBeNull();
  });

  it("refuses to measure from a ledger that does not hold, rather than count from part of it", async () => {
    const d = await drill({ defend: "on" });
    const chain = copy(d.w.chain);
    (chain[0] as Entry).at = "2026-01-01T00:00:00Z";
    const defend = readDefendLedger({ read_at: "2026-12-01T00:00:00Z", items: chain }, 0, 9e15);
    expect(() => measure({ ...d.records, defend }, d.r.names, true)).toThrow(DrillRefused);
  });

  it("projects IAM attach and boundary aws_request_id through defendEntryOf for CloudTrail join", () => {
    const actHash = "a".repeat(64);
    const roleArn = "arn:aws:iam::111122223333:role/ci-deployer";
    const reqAttach = "11111111-2222-4333-8444-555555555555";
    const reqBoundary = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    const attachEntry = defendEntryOf({
      seq: 1,
      at: "2026-10-19T12:01:00Z",
      kind: "applied",
      act_hash: actHash,
      call: { op: "attach_role_policy", resource_arn: roleArn, outcome: "ok", aws_request_id: reqAttach },
    } as never);
    expect(attachEntry.call?.aws_request_id).toBe(reqAttach);
    const putEntry = defendEntryOf({
      seq: 2,
      at: "2026-10-19T12:02:00Z",
      kind: "applied",
      act_hash: actHash,
      call: { op: "put_role_permissions_boundary", resource_arn: roleArn, outcome: "ok", aws_request_id: reqBoundary },
    } as never);
    expect(putEntry.call?.aws_request_id).toBe(reqBoundary);
  });
});
