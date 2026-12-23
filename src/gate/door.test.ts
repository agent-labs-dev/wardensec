import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import type { DecisionView, FoldState } from "../authority/kernel/fold.js";
import type { Invite, Keeper } from "../authority/kernel/keepers.js";
import { emailHmac } from "../authority/people-hmac.js";
import { AwsError, errorKind, TransportError } from "../awslite/http.js";
import type { CognitoClient, DoorUser } from "../awslite/svc/cognito.js";
import { statusWords, whenInWords } from "../console/pages/ledger.js";
import { DOOR_WORDS } from "../console/words/install.js";
import { doorBytes, doorKey } from "../notary/door-address.js";
import { recordingAws } from "../setup/__fixtures__/verified.js";
import { reissueDoor } from "../setup/door.js";
import { foldWith } from "./__fixtures__/fold.js";
import { MemoryGateStore } from "./__fixtures__/gate-store.js";
import { GATE_CODES } from "./api.js";
import {
  DOOR_RESEND_MAX,
  type DoorDeps,
  OWNER_DOOR,
  ownerFingerprint,
  pagerConfirmed,
  personDoor,
  reconcileDoors,
  TEMP_PASSWORD_MS,
} from "./door.js";
import type { JournalPlan } from "./journal.js";
import { sequenceKey } from "./lease.js";
import { type ReconcileDeps, reconcile } from "./reconcile.js";
import { finishRecord } from "./record-refusal.js";

// (6): door users come only from effective `keeper.invite` and `people.set` records, each created with AdminCreateUser
// from the address the notary stored, and only when that address hashes to the record's `email_hmac` under the people
// key. Removal deletes; only `wd-` users are ever touched; no address enters a template, a parameter, a journal or a
// refusal.

const T0 = Date.parse("2027-04-04T00:00:00Z");
const DAY = 86_400_000;
const HOUR = 3_600_000;
const POOL = "eu-west-1_AbCdEf123";
const KEY = new Uint8Array(32).fill(7);
const ADA = "ada@example.com";
const BO = "bo@example.com";
const CAM = "cam@example.com";
const H = (a: string) => emailHmac(KEY, a);
const INV_BO = "1".repeat(64);
const SET_CAM = "2".repeat(64);
const KB = "k_01MAB63Q4E3W5HST0GK2N3BPXB";
const BO_DOOR = "wd-k_01mab63q4e3w5hst0gk2n3bpxb";

const founder: Keeper = {
  keeper_id: "k_01J9Z3N0S2QX8R4V6T7W5Y1MA0",
  email_hmac: H(ADA),
  display: "Ada",
  state: "confirmed",
  credentials: [],
  accept: null,
  confirmed_seq: 0,
  removed_seq: null,
};
const inviteBo: Invite = {
  seq: 1,
  body_sha256: INV_BO,
  keeper_id: KB,
  email_hmac: H(BO),
  display: "Bo",
  expires_ms: T0 + 6 * DAY,
  used: false,
};

function roster(keepers: readonly Keeper[], invites: readonly Invite[]): FoldState["roster"] {
  return { keepers, invites, tombstoned_ids: [], tombstoned_spkis: [], deny_aaguids: [] };
}

function folded(
  o: { invites?: Invite[]; keepers?: Keeper[]; cam?: boolean; waiting?: FoldState["decisions"] } = {},
): FoldState {
  return foldWith([], {
    roster: roster(o.keepers ?? [founder], o.invites ?? [inviteBo]),
    people: o.cam === false ? [] : [{ email_hmac: H(CAM), display: "Cam", role: "viewer" }],
    people_records: o.cam === false ? [] : [{ email_hmac: H(CAM), body_sha256: SET_CAM }],
    decisions: o.waiting ?? [],
  });
}

// Cam's `people.set` still waiting: short of approvals, or approved and in the viewer hold.
const camWaiting = (status: "pending" | "locked"): FoldState["decisions"] => [
  {
    source: "hub",
    seq: 3,
    lm: T0,
    body_sha256: SET_CAM,
    kind: "people.set",
    cls: "access",
    author: founder.keeper_id,
    subject: null,
    counted: status === "locked" ? [founder.keeper_id] : [],
    need: 1,
    solo: true,
    active_ms: status === "locked" ? T0 : null,
    lock_s: 900,
    status,
    // As the fold gives a locked record: it takes effect when the lock ends, and applies after the settle window.
    ...(status === "locked" ? { effective_at: T0 + 15 * 60_000, apply_at: T0 + 20 * 60_000 } : {}),
    reader: { email_hmac: H(CAM), display: "Cam", role: "viewer" },
  },
];

class FakePool
  implements Pick<CognitoClient, "adminCreateUser" | "adminGetUser" | "adminDeleteUser" | "listDoorUsers">
{
  readonly users = new Map<string, DoorUser & { address: string | null }>();
  readonly calls: string[] = [];
  /** A create the pool answers with this error instead, by username. */
  readonly refuse = new Map<string, Error>();
  /** Usernames the pool creates before it answers with the refusal. */
  readonly makesThenRefuses = new Set<string>();
  constructor(private readonly now: () => number) {}
  add(username: string, status = "CONFIRMED", modified = T0): void {
    this.users.set(username.toLowerCase(), {
      username,
      status,
      enabled: true,
      created: new Date(modified),
      modified: new Date(modified),
      address: username.toLowerCase() === OWNER_DOOR ? ADA : null,
    });
  }
  adminCreateUser(pool: string, username: string, send: { address: string; inviteMarker?: string } | { resend: true }) {
    expect(pool).toBe(POOL);
    expect(username).toMatch(/^wd-/);
    if ("resend" in send) {
      this.calls.push(`resend ${username}`);
      const refusal = this.refuse.get(username);
      if (refusal && !this.makesThenRefuses.has(username)) return Promise.reject(refusal);
      const u = this.users.get(username.toLowerCase());
      if (u === undefined) throw new Error("no user");
      this.users.set(username.toLowerCase(), { ...u, modified: new Date(this.now()) });
      return refusal ? Promise.reject(refusal) : Promise.resolve(u);
    }
    this.calls.push(`create ${username}`);
    const no = this.refuse.get(username);
    if (no !== undefined && !this.makesThenRefuses.has(username)) return Promise.reject(no);
    const u = {
      username: username.toLowerCase(),
      status: "FORCE_CHANGE_PASSWORD",
      enabled: true,
      created: new Date(this.now()),
      modified: new Date(this.now()),
      ...(send.inviteMarker ? { inviteMarker: send.inviteMarker } : {}),
      subject: `id-${this.now()}`,
      address: send.address,
    };
    this.users.set(username.toLowerCase(), u);
    if (no !== undefined) return Promise.reject(no);
    return Promise.resolve(u);
  }
  adminGetUser(_pool: string, username: string, expectedAddress?: string) {
    const user = this.users.get(username.toLowerCase());
    return Promise.resolve(
      user && expectedAddress ? { ...user, matchesAddress: user.address === expectedAddress } : (user ?? null),
    );
  }
  adminDeleteUser(_pool: string, username: string, pending?: { subject: string; marker: string }) {
    if (pending) {
      const user = this.users.get(username.toLowerCase());
      if (
        user?.subject !== pending.subject ||
        user.inviteMarker !== pending.marker ||
        user.status !== "FORCE_CHANGE_PASSWORD"
      )
        return Promise.resolve(false);
    }
    expect(username).toMatch(/^wd-/);
    this.calls.push(`delete ${username}`);
    return Promise.resolve(this.users.delete(username.toLowerCase()));
  }
  listDoorUsers(_pool: string, _token: string | null) {
    const items = [...this.users.values()].filter((u) => u.username.toLowerCase().startsWith("wd-"));
    return Promise.resolve({ items, next: null });
  }
}

// The install's pager: confirmed, unconfirmed, unread, or refusing the publish; every notice it took is kept.
class FakePager {
  readonly sent: { subject: string; text: string }[] = [];
  /** Refuse only the next this many publishes, whatever the mode. */
  failNext = 0;
  loseReply = false;
  constructor(public mode: "confirmed" | "unconfirmed" | "unread" | "refuses") {}
  publish(subject: string, text: string): Promise<void> {
    if (this.failNext > 0) {
      this.failNext--;
      return Promise.reject(new Error("throttled"));
    }
    if (this.mode === "refuses") return Promise.reject(new Error("AuthorizationError"));
    this.sent.push({ subject, text });
    return this.loseReply ? Promise.reject(new Error("reply lost")) : Promise.resolve();
  }
  confirmed(): Promise<boolean | null> {
    if (this.mode === "unread") return Promise.reject(new Error("throttled"));
    return Promise.resolve(this.mode !== "unconfirmed");
  }
}

function harness(o: { owner?: string | null; pager?: FakePager["mode"] | "none" } = {}) {
  let t = T0;
  const now = () => t;
  const store = new MemoryGateStore(now);
  const pool = new FakePool(now);
  const pager = new FakePager(o.pager === undefined || o.pager === "none" ? "confirmed" : o.pager);
  const stage = (record: string, address: string) =>
    store.objects.set(doorKey(record), { bytes: doorBytes(address), modified_ms: t });
  const deps: DoorDeps = {
    poolId: POOL,
    cognito: pool,
    store,
    peopleKey: () => Promise.resolve(KEY),
    now,
    ...(o.owner === undefined ? {} : { ownerAddress: () => Promise.resolve(o.owner ?? null) }),
    ...(o.pager === "none" ? {} : { pager }),
  };
  return { deps, store, pool, pager, stage, advance: (ms: number) => (t += ms) };
}

describe("door users from the roster", () => {
  it("retains shipped signed door confirmations and username resend budgets", async () => {
    const h = harness();
    h.pool.add(CAM_DOOR, "FORCE_CHANGE_PASSWORD");
    await finishRecord(h.store, { record_sha256: SET_CAM, outcome: "applied" });
    const state = folded({ invites: [] });
    expect((await reconcileDoors(state, h.deps)).rows).toContainEqual({
      username: CAM_DOOR,
      record_sha256: SET_CAM,
      state: "invited",
    });
    for (let n = 1; n <= DOOR_RESEND_MAX; n++)
      await h.store.putIfAbsent(
        `gate/door/resend/${CAM_DOOR}/${n}.json`,
        Buffer.from(JSON.stringify({ v: 1, at_ms: T0 })),
      );
    expect((await reconcileDoors(state, h.deps)).rows).toContainEqual({
      username: CAM_DOOR,
      record_sha256: SET_CAM,
      state: "resent",
    });
    h.advance(TEMP_PASSWORD_MS + 1);
    expect((await reconcileDoors(state, h.deps)).rows).toContainEqual({
      username: CAM_DOOR,
      record_sha256: SET_CAM,
      state: "not_accepted",
    });
    expect(h.pool.calls).not.toContain(`resend ${CAM_DOOR}`);
  });
  it("creates a keeper's and a reader's door from the stored address when it hashes to the record's email_hmac", async () => {
    const h = harness();
    h.stage(INV_BO, BO);
    h.stage(SET_CAM, CAM);
    h.pool.add(OWNER_DOOR);
    const out = await reconcileDoors(folded(), h.deps);
    expect(h.pool.calls.sort()).toEqual([`create ${personDoor(H(CAM))}`, `create ${BO_DOOR}`].sort());
    expect(h.pool.users.get(BO_DOOR)?.address).toBe(BO);
    expect(h.pool.users.get(personDoor(H(CAM)))?.address).toBe(CAM);
    for (let i = 0; i < 3; i++) {
      expect((await reconcileDoors(folded(), h.deps)).rows).toEqual(out.rows);
    }
    expect(h.pool.calls).toHaveLength(2);
    expect(out.refusals).toEqual([]);
    expect(out.records).toEqual(
      expect.arrayContaining([
        { record_sha256: INV_BO, outcome: "applied" },
        { record_sha256: SET_CAM, outcome: "applied" },
      ]),
    );
    expect(out.rows).toContainEqual({ username: BO_DOOR, record_sha256: INV_BO, state: "invited" });
    expect(out.rows).toContainEqual({ username: OWNER_DOOR, record_sha256: null, state: "open" });
  });

  it("mails an approved viewer at once, in their hold, and journals no outcome for a record not yet applied", async () => {
    const h = harness();
    h.stage(SET_CAM, CAM);
    h.pool.add(OWNER_DOOR);
    h.pool.add(BO_DOOR);
    const out = await reconcileDoors(folded({ cam: false, waiting: camWaiting("locked") }), h.deps);
    expect(h.pool.calls).toEqual([`create ${personDoor(H(CAM))}`]);
    expect(h.pool.users.get(personDoor(H(CAM)))?.address).toBe(CAM);
    expect(out.rows).toContainEqual({ username: personDoor(H(CAM)), record_sha256: SET_CAM, state: "invited" });
    expect(out.records.some((r) => r.record_sha256 === SET_CAM)).toBe(false);
    // The next run keeps the door and still journals nothing for the waiting record.
    const again = await reconcileDoors(folded({ cam: false, waiting: camWaiting("locked") }), h.deps);
    expect(h.pool.calls).toEqual([`create ${personDoor(H(CAM))}`]);
    expect(again.records.some((r) => r.record_sha256 === SET_CAM)).toBe(false);
  });

  it("mails no viewer whose approvals are short, and deletes the door of one vetoed in the hold", async () => {
    const h = harness();
    h.stage(SET_CAM, CAM);
    h.pool.add(OWNER_DOOR);
    h.pool.add(BO_DOOR);
    await reconcileDoors(folded({ cam: false, waiting: camWaiting("pending") }), h.deps);
    expect(h.pool.calls).toEqual([]);
    h.pool.add(personDoor(H(CAM)), "FORCE_CHANGE_PASSWORD");
    await reconcileDoors(folded({ cam: false, waiting: [] }), h.deps);
    expect(h.pool.calls).toEqual([`delete ${personDoor(H(CAM))}`]);
  });

  it("tells the pager first, by name, address, time and how to cancel, then mails the viewer; once only", async () => {
    const h = harness();
    h.stage(SET_CAM, CAM);
    h.pool.add(OWNER_DOOR);
    h.pool.add(BO_DOOR);
    await reconcileDoors(folded({ cam: false, waiting: camWaiting("locked") }), h.deps);
    expect(h.pager.sent).toHaveLength(1);
    expect(h.pager.sent[0]?.subject).toBe("Warden: a viewer is being added to your console");
    expect(h.pager.sent[0]?.text).toContain(
      `A viewer the approver named "Cam" (${CAM}) was approved to read your Warden console.`,
    );
    expect(h.pager.sent[0]?.text).toContain(
      "They can read from 2027-04-04 00:20 UTC; their sign-in is mailed to them now.",
    );
    expect(h.pager.sent[0]?.text).toContain(
      "If you did not mean this, veto it under Needs you in your console before 2027-04-04 00:15 UTC.",
    );
    expect(h.pool.calls).toEqual([`create ${personDoor(H(CAM))}`]);
    h.advance(60_000);
    await reconcileDoors(folded({ cam: false, waiting: camWaiting("locked") }), h.deps);
    expect(h.pager.sent).toHaveLength(1);
    expect(h.pool.calls).toEqual([`create ${personDoor(H(CAM))}`]);
  });

  it("tells the owner the last minute a cancel counts, the record's effective time, never the time they can read", async () => {
    // Signed at 00:00:13: the lock ends at 00:15:13, and a cancel written after it is ignored; it applies at 00:20:13.
    const h = harness();
    h.stage(SET_CAM, CAM);
    const waiting = camWaiting("locked").map((d) => ({
      ...d,
      effective_at: T0 + 15 * 60_000 + 13_000,
      apply_at: T0 + 20 * 60_000 + 13_000,
    }));
    await reconcileDoors(folded({ cam: false, waiting }), h.deps);
    const text = h.pager.sent[0]?.text ?? "";
    expect(text).toContain("They can read from 2027-04-04 00:21 UTC;");
    expect(text).toContain("veto it under Needs you in your console before 2027-04-04 00:15 UTC.");
    expect(text).not.toContain("00:21 UTC.");
  });

  it("says a notice sent after the record took effect can no longer be canceled", async () => {
    const h = harness();
    h.stage(SET_CAM, CAM);
    h.advance(16 * 60_000);
    await reconcileDoors(folded({ cam: false, waiting: camWaiting("locked") }), h.deps);
    const text = h.pager.sent[0]?.text ?? "";
    expect(text).toContain("It can no longer be canceled. Once they read, remove them under Settings, People.");
    expect(text).not.toContain("cancel it on the Ledger");
  });

  it("holds the door for the whole hold after a notice that went out late", async () => {
    const h = harness();
    h.stage(SET_CAM, CAM);
    h.advance(10 * 60_000);
    const late = await reconcileDoors(folded({ cam: false, waiting: camWaiting("locked") }), h.deps);
    expect(h.pager.sent[0]?.text).toContain(
      "They can read from 2027-04-04 00:25 UTC at the earliest; their sign-in is mailed at the install service's first run after then.",
    );
    expect(late.rows).toContainEqual({ username: personDoor(H(CAM)), record_sha256: SET_CAM, state: "held" });
    expect(h.pool.calls).toEqual([]);
    h.advance(15 * 60_000);
    await reconcileDoors(folded({ cam: false, waiting: camWaiting("locked") }), h.deps);
    expect(h.pool.calls).toEqual([`create ${personDoor(H(CAM))}`]);
    expect(h.pager.sent).toHaveLength(1);
  });

  it.each([["unconfirmed"], ["unread"], ["none"]] as const)(
    "with no Witness and a pager %s, sends nothing and holds the door for the access day",
    async (mode) => {
      const h = harness({ pager: mode });
      h.stage(SET_CAM, CAM);
      const out = await reconcileDoors(folded({ cam: false, waiting: camWaiting("locked") }), h.deps);
      expect(h.pager.sent).toEqual([]);
      expect(out.rows).toContainEqual({ username: personDoor(H(CAM)), record_sha256: SET_CAM, state: "held_day" });
      h.advance(HOUR - 60_000);
      await reconcileDoors(folded({ cam: false, waiting: camWaiting("locked") }), h.deps);
      expect(h.pool.calls).toEqual([]);
      h.advance(60_000);
      await reconcileDoors(folded({ cam: false, waiting: camWaiting("locked") }), h.deps);
      expect(h.pool.calls).toEqual([`create ${personDoor(H(CAM))}`]);
    },
  );

  it("holds a viewer re-added before their old sign-in was deleted: the notice first, the door only after it", async () => {
    for (const mode of ["unconfirmed", "confirmed"] as const) {
      const h = harness({ pager: mode });
      h.stage(SET_CAM, CAM);
      h.pool.add(personDoor(H(CAM)));
      h.advance(10 * 60_000);
      const out = await reconcileDoors(folded({ cam: false, waiting: camWaiting("locked") }), h.deps);
      expect(h.pool.calls).toEqual([`delete ${personDoor(H(CAM))}`]);
      expect(out.rows).toContainEqual({
        username: personDoor(H(CAM)),
        record_sha256: SET_CAM,
        state: mode === "confirmed" ? "held" : "held_day",
      });
      expect(h.pager.sent).toHaveLength(mode === "confirmed" ? 1 : 0);
    }
  });

  it("keeps a viewer pager claim without a sent or cancelled receipt after a lost reply", async () => {
    const h = harness();
    h.pager.loseReply = true;
    h.stage(SET_CAM, CAM);
    const waiting = camWaiting("locked");
    const before = await reconcileDoors(folded({ cam: false, waiting }), h.deps);
    expect(before.rows.find((row) => row.record_sha256 === SET_CAM)?.state).toBe("notice_refused");
    const prefix = `gate/door/notice/${SET_CAM}/`;
    expect(h.pager.sent).toHaveLength(1);
    expect(h.store.keys(prefix)).toEqual([`${prefix}claim.json`]);
    await reconcileDoors(folded({ cam: false, waiting: waiting.map((d) => ({ ...d, status: "vetoed" })) }), h.deps);
    expect(h.store.keys(prefix)).toEqual([`${prefix}claim.json`]);
  });

  it("keeps a refusal notice claim without a sent receipt after a lost pager reply", async () => {
    const h = harness();
    h.pager.loseReply = true;
    h.stage(SET_CAM, CAM);
    h.pool.refuse.set(CAM_DOOR, poolSays("AliasExistsException"));
    for (let i = 0; i < 2; i++) await reconcileDoors(folded({ invites: [] }), h.deps);
    expect(h.pager.sent).toHaveLength(1);
    expect(h.store.keys(`gate/door/notice/${SET_CAM}/`)).toEqual([]);
  });

  it("counts only a confirmed e-mail subscription as a pager that tells someone", () => {
    const arn = "arn:aws:sns:eu-west-1:111111111111:wardensec-pager:0f1e2d3c";
    expect(pagerConfirmed([{ protocol: "email", subscriptionArn: arn }])).toBe(true);
    expect(pagerConfirmed([{ protocol: "email", subscriptionArn: "PendingConfirmation" }])).toBe(false);
    expect(pagerConfirmed([{ protocol: "email", subscriptionArn: "Deleted" }])).toBe(false);
    expect(pagerConfirmed([{ protocol: "https", subscriptionArn: arn }])).toBe(false);
    expect(pagerConfirmed([])).toBe(false);
  });

  it("falls back to the access day when the pager refuses the notice, and never sends it again", async () => {
    const h = harness({ pager: "refuses" });
    h.stage(SET_CAM, CAM);
    const out = await reconcileDoors(folded({ cam: false, waiting: camWaiting("locked") }), h.deps);
    expect(out.rows).toContainEqual({ username: personDoor(H(CAM)), record_sha256: SET_CAM, state: "notice_refused" });
    h.pager.mode = "confirmed";
    h.advance(20 * 60_000);
    const again = await reconcileDoors(folded({ cam: false, waiting: camWaiting("locked") }), h.deps);
    expect(h.pager.sent).toEqual([]);
    expect(h.pool.calls).toEqual([]);
    expect(again.rows).toContainEqual({
      username: personDoor(H(CAM)),
      record_sha256: SET_CAM,
      state: "notice_refused",
    });
    h.advance(DAY);
    await reconcileDoors(folded({ cam: false, waiting: camWaiting("locked") }), h.deps);
    expect(h.pool.calls).toEqual([`create ${personDoor(H(CAM))}`]);
  });

  it("makes no door for a viewer cancelled after the notice, and says so once", async () => {
    const h = harness();
    h.stage(SET_CAM, CAM);
    h.advance(10 * 60_000);
    await reconcileDoors(folded({ cam: false, waiting: camWaiting("locked") }), h.deps);
    const vetoed = camWaiting("locked").map((d) => ({ ...d, status: "vetoed" as const }));
    const out = await reconcileDoors(folded({ cam: false, waiting: vetoed }), h.deps);
    expect(out.rows.filter((r) => r.state === "cancelled")).toEqual([
      { username: personDoor(H(CAM)), record_sha256: SET_CAM, state: "cancelled" },
    ]);
    const again = await reconcileDoors(folded({ cam: false, waiting: vetoed }), h.deps);
    expect(again.rows.some((r) => r.state === "cancelled")).toBe(false);
    expect(h.pool.calls).toEqual([]);
  });

  it("sends no notice with a Witness bound, nor with two approvers: the door follows the record", async () => {
    const witness = {
      account_id: "111111111111",
      region: "eu-west-1",
      checkpoint_spki: "x",
      notice_policy_sha256: "d",
    };
    for (const state of [
      { ...folded({ cam: false, waiting: camWaiting("locked") }), witness },
      folded({ cam: false, waiting: camWaiting("locked").map((d) => ({ ...d, solo: false })) }),
    ]) {
      const h = harness({ pager: "unconfirmed" });
      h.stage(SET_CAM, CAM);
      await reconcileDoors(state as FoldState, h.deps);
      expect(h.pager.sent).toEqual([]);
      expect(h.pool.calls).toEqual([`create ${personDoor(H(CAM))}`]);
    }
  });

  it("refuses a swapped address with GATE_DOOR_ADDRESS_MISMATCH and creates no user", async () => {
    expect(GATE_CODES).toContain("GATE_DOOR_ADDRESS_MISMATCH");
    const h = harness();
    h.stage(INV_BO, "mallory@example.com");
    const out = await reconcileDoors(folded({ cam: false }), h.deps);
    expect(h.pool.calls).toEqual([]);
    expect(out.refusals.map((r) => r.code)).toEqual(["GATE_DOOR_ADDRESS_MISMATCH"]);
    expect(out.records).toEqual([
      { record_sha256: INV_BO, authority: "gate", outcome: "refused", refusal: "GATE_DOOR_ADDRESS_MISMATCH" },
    ]);
    expect(out.rows).toContainEqual({ username: BO_DOOR, record_sha256: INV_BO, state: "mismatch" });
    // The refusal names the record, never either address.
    expect(JSON.stringify(out)).not.toMatch(/@/);
  });

  it("keeps a malformed invitation opening refused after a readable address appears", async () => {
    const h = harness();
    await h.store.putIfAbsent(doorKey(INV_BO), new TextEncoder().encode("{}"));
    const first = await reconcileDoors(folded({ cam: false }), h.deps);
    const refusal = {
      record_sha256: INV_BO,
      authority: "gate",
      outcome: "refused",
      refusal: "GATE_DOOR_ADDRESS_MISMATCH",
    };
    expect(first.records).toContainEqual(refusal);
    h.stage(INV_BO, BO);
    const next = await reconcileDoors(folded({ cam: false }), h.deps);
    expect(next.records).toContainEqual(refusal);
    expect(h.pool.calls).toEqual([]);
  });

  it("creates nothing for a record with no stored address, an expired invite, or a used one", async () => {
    const h = harness();
    const expired = { ...inviteBo, body_sha256: "3".repeat(64), keeper_id: "k_EXPIRED", expires_ms: T0 - 1 };
    h.stage(expired.body_sha256, BO);
    const out = await reconcileDoors(folded({ invites: [inviteBo, expired], cam: false }), h.deps);
    expect(h.pool.calls).toEqual([]);
    expect(out.rows).toContainEqual({ username: BO_DOOR, record_sha256: INV_BO, state: "no_address" });
    expect(out.rows.some((r) => r.username === "wd-k_expired")).toBe(false);
  });

  it("keeps a listed mixed-case invitation and deletes it by its listed name once it expires", async () => {
    const h = harness();
    const listed = "wd-k_01MAB63Q4E3W5HST0GK2N3bpxb";
    h.pool.add(OWNER_DOOR);
    h.pool.add(listed, "FORCE_CHANGE_PASSWORD");
    await finishRecord(h.store, { record_sha256: INV_BO, outcome: "applied" });
    const state = folded({ cam: false });
    for (let i = 0; i < 3; i++) {
      const { rows } = await reconcileDoors(state, h.deps);
      expect(rows).toContainEqual({ username: BO_DOOR, record_sha256: INV_BO, state: "invited" });
      expect(rows.some((r) => r.state === "removed")).toBe(false);
    }
    expect(h.pool.calls).toEqual([]);
    h.advance(6 * DAY);
    const { rows } = await reconcileDoors(state, h.deps);
    expect(rows).toContainEqual({ username: BO_DOOR, record_sha256: null, state: "removed" });
    await reconcileDoors(state, h.deps);
    expect(h.pool.calls).toEqual([`delete ${listed}`]);
  });

  it("deletes the door of a removed keeper, a removed reader and an expired invite at the next reconcile", async () => {
    const h = harness();
    h.pool.add(OWNER_DOOR);
    h.pool.add(BO_DOOR);
    h.pool.add(personDoor(H(CAM)));
    h.pool.add("wd-k_GONE");
    const removed: Keeper = { ...founder, keeper_id: "k_GONE", state: "removed", removed_seq: 4, accept: null };
    const out = await reconcileDoors(folded({ keepers: [founder, removed], invites: [], cam: false }), h.deps);
    expect(h.pool.calls.sort()).toEqual(
      [`delete ${personDoor(H(CAM))}`, "delete wd-k_GONE", `delete ${BO_DOOR}`].sort(),
    );
    expect(h.pool.users.has(OWNER_DOOR)).toBe(true);
    expect(out.rows).toContainEqual({ username: "wd-k_gone", record_sha256: null, state: "removed" });
  });

  it("keeps a confirmed keeper's door, and the founder's pre-genesis door while the founder is a keeper", async () => {
    const h = harness();
    const bo: Keeper = {
      ...founder,
      keeper_id: KB,
      email_hmac: H(BO),
      accept: { seq: 2, body_sha256: "4".repeat(64), lm: T0, fingerprints: [] },
    };
    h.pool.add(OWNER_DOOR);
    h.pool.add(BO_DOOR);
    await reconcileDoors(
      folded({ keepers: [founder, bo], invites: [{ ...inviteBo, used: true }], cam: false }),
      h.deps,
    );
    expect(h.pool.calls).toEqual([]);
    // The founder removed: the pre-genesis door goes too.
    await reconcileDoors(
      folded({ keepers: [{ ...founder, state: "removed", removed_seq: 5 }, bo], invites: [], cam: false }),
      h.deps,
    );
    expect(h.pool.calls).toEqual([`delete ${OWNER_DOOR}`]);
  });

  // A regenesis founder (accept null) never maps to wd-owner, which would inherit the removed founder's login.
  it("gives a regenesis founder a door of their own from the regenesis record's address, and deletes wd-owner", async () => {
    const DAN = "dan@example.com";
    const REGEN = "9".repeat(64);
    const KD = "k_01J9Z3N0S2QX8R4V6T7W5Y1MD0";
    const dan: Keeper = { ...founder, keeper_id: KD, email_hmac: H(DAN), display: "Dan", confirmed_seq: 9 };
    const withOwner = (stage: boolean) => {
      const h = harness();
      h.pool.add(OWNER_DOOR);
      if (stage) h.stage(REGEN, DAN);
      return h;
    };
    const fold = foldWith([], {
      roster: roster([{ ...founder, state: "removed", removed_seq: 9 }, dan], []),
      people: [],
      people_records: [],
      decisions: [
        { kind: "regenesis", status: "applied", seq: 9, body_sha256: REGEN },
      ] as unknown as FoldState["decisions"],
    });
    const h = withOwner(true);
    const out = await reconcileDoors(fold, h.deps);
    expect(h.pool.calls.sort()).toEqual([`create wd-${KD.toLowerCase()}`, `delete ${OWNER_DOOR}`].sort());
    expect(h.pool.users.get(`wd-${KD.toLowerCase()}`)?.address).toBe(DAN);
    expect(out.rows).toContainEqual({ username: `wd-${KD.toLowerCase()}`, record_sha256: REGEN, state: "invited" });
    expect((await reconcileDoors(fold, h.deps)).rows).toEqual(out.rows.filter((r) => r.state !== "removed"));
    expect(h.pool.calls).toHaveLength(2);
    // A stored address that is not the new founder's: no door, and the old founder's is still removed.
    const swapped = harness();
    swapped.pool.add(OWNER_DOOR);
    swapped.stage(REGEN, ADA);
    const bad = await reconcileDoors(fold, swapped.deps);
    expect(swapped.pool.calls).toEqual([`delete ${OWNER_DOOR}`]);
    expect(bad.refusals[0]?.code).toBe("GATE_DOOR_ADDRESS_MISMATCH");
    // No address stored with the regenesis: no door, said so.
    const none = withOwner(false);
    expect((await reconcileDoors(fold, none.deps)).rows).toContainEqual({
      username: `wd-${KD.toLowerCase()}`,
      record_sha256: REGEN,
      state: "no_address",
    });
  });

  it("never touches a user outside wd-, even one the pool lists", async () => {
    const h = harness();
    h.pool.add(OWNER_DOOR);
    h.pool.users.set("admin", { ...(h.pool.users.get(OWNER_DOOR) as DoorUser & { address: null }), username: "admin" });
    await reconcileDoors(folded({ invites: [], cam: false }), h.deps);
    expect(h.pool.users.has("admin")).toBe(true);
    expect(h.pool.calls).toEqual([]);
  });

  it("re-sends a lapsed temporary password at most twice, then says the invitation was not accepted", async () => {
    const h = harness();
    h.stage(INV_BO, BO);
    const state = folded({ cam: false, invites: [{ ...inviteBo, expires_ms: T0 + 99 * DAY }] });
    h.pool.add(OWNER_DOOR);
    await reconcileDoors(state, h.deps);
    expect(h.pool.calls).toEqual([`create ${BO_DOOR}`]);
    h.advance(TEMP_PASSWORD_MS - 1);
    await reconcileDoors(state, h.deps);
    expect(h.pool.calls).toHaveLength(1);
    const states: string[] = [];
    for (let i = 0; i < DOOR_RESEND_MAX + 2; i++) {
      h.advance(TEMP_PASSWORD_MS + 1);
      const out = await reconcileDoors(state, h.deps);
      states.push(out.rows.find((r) => r.username === BO_DOOR)?.state ?? "");
    }
    expect(h.pool.calls.filter((c) => c.startsWith("resend"))).toHaveLength(DOOR_RESEND_MAX);
    expect(states).toEqual(["resent", "resent", "not_accepted", "not_accepted"]);
  });
});

// The pool answers a create with an error AWS names: the address already signs in, the mail could not be sent, or
// another refusal. Each leaves the viewer without a sign-in, said so, told once, and needs a fresh signature.
const poolSays = (code: string) => new AwsError("cognito-idp", "AdminCreateUser", "client", 400, code, null);
const CAM_DOOR = personDoor(H(CAM));

describe("a sign-in the pool will not make", () => {
  it.each([personDoor(H(BO)), "wd-k_01J9Z3N0S2QX8R4V6T7W5Y1MC0"])(
    "releases the previous alias on %s before creating its keeper invitation",
    async (obsolete) => {
      const h = harness();
      h.stage(INV_BO, BO);
      h.pool.add(OWNER_DOOR);
      h.pool.add(obsolete);
      const create = h.pool.adminCreateUser.bind(h.pool);
      h.pool.adminCreateUser = (pool, name, send) => {
        if (h.pool.users.has(obsolete.toLowerCase())) return Promise.reject(poolSays("AliasExistsException"));
        return create(pool, name, send);
      };
      const out = await reconcileDoors(folded({ cam: false }), h.deps);
      expect(h.pool.calls).toEqual([`delete ${obsolete}`, `create ${BO_DOOR}`]);
      expect(out.records).toContainEqual({ record_sha256: INV_BO, outcome: "applied" });
      expect(out.refusals).toEqual([]);
      await reconcileDoors(folded({ cam: false }), h.deps);
      expect(h.pool.calls).toHaveLength(2);
    },
  );

  it.each(["incomplete list", "delete failed"])(
    "leaves a replacement invitation retryable after %s",
    async (failure) => {
      const h = harness();
      const old = personDoor(H(BO));
      h.stage(INV_BO, BO);
      h.pool.add(OWNER_DOOR);
      h.pool.add(old);
      const user = h.pool.users.get(old);
      if (!user) throw new Error("missing old user");
      h.pool.users.set(old, { ...user, address: BO });
      const cognito =
        failure === "delete failed"
          ? { adminDeleteUser: () => Promise.reject(new Error("unavailable")) }
          : {
              listDoorUsers: (_pool: string, token: string | null) =>
                token ? Promise.reject(new Error("unread")) : Promise.resolve({ items: [user], next: "more" }),
            };
      const partial = await reconcileDoors(folded({ cam: false }), {
        ...h.deps,
        cognito: {
          adminGetUser: h.pool.adminGetUser.bind(h.pool),
          adminCreateUser: h.pool.adminCreateUser.bind(h.pool),
          adminDeleteUser: h.pool.adminDeleteUser.bind(h.pool),
          listDoorUsers: h.pool.listDoorUsers.bind(h.pool),
          ...cognito,
        },
      });
      expect(partial.rows).toContainEqual({ username: BO_DOOR, record_sha256: INV_BO, state: "unread" });
      expect(h.pool.calls).toEqual([]);
      expect(h.store.keys(`gate/refusals/${INV_BO}`)).toEqual([]);
      expect((await reconcileDoors(folded({ cam: false }), h.deps)).records).toContainEqual({
        record_sha256: INV_BO,
        outcome: "applied",
      });
    },
  );

  it.each([
    ["UsernameExistsException", "username_taken", "GATE_DOOR_USERNAME_TAKEN"],
    ["AliasExistsException", "address_taken", "GATE_DOOR_ADDRESS_TAKEN"],
    ["CodeDeliveryFailureException", "mail_failed", "GATE_DOOR_MAIL_FAILED"],
    ["InvalidParameterException", "create_refused", "GATE_DOOR_CREATE_REFUSED"],
  ] as const)(
    "records an applied viewer's %s as %s, with the reason, and never as applied",
    async (code, state, gate) => {
      if (code === "UsernameExistsException" || code === "AliasExistsException")
        expect(DOOR_WORDS.states[state]).toContain(
          code === "UsernameExistsException" ? "username is already in use" : "address was already in use",
        );
      expect(GATE_CODES).toContain(gate);
      const h = harness();
      h.stage(SET_CAM, CAM);
      h.pool.add(OWNER_DOOR);
      h.pool.add(BO_DOOR);
      h.pool.refuse.set(CAM_DOOR, poolSays(code));
      const out = await reconcileDoors(folded(), h.deps);
      expect(out.rows).toContainEqual({ username: CAM_DOOR, record_sha256: SET_CAM, state });
      expect(out.records.filter((r) => r.record_sha256 === SET_CAM)).toEqual([
        { record_sha256: SET_CAM, authority: "gate", outcome: "refused", refusal: gate },
      ]);
      expect(out.refusals).toEqual([{ code: gate, detail: expect.stringContaining(SET_CAM) }]);
      expect(out.refusals[0]?.detail).toContain(code);
      expect(JSON.stringify(out)).not.toMatch(/@/);
    },
  );

  it("tells the pager once and needs a fresh signature if the pool conflict clears", async () => {
    const h = harness();
    h.stage(SET_CAM, CAM);
    h.pool.add(OWNER_DOOR);
    h.pool.add(BO_DOOR);
    h.pool.refuse.set(CAM_DOOR, poolSays("AliasExistsException"));
    await reconcileDoors(folded(), h.deps);
    expect(h.pager.sent).toHaveLength(1);
    expect(h.pager.sent[0]?.subject).toBe("Warden: a person could not be given a sign-in");
    expect(h.pager.sent[0]?.text).toContain('"Cam"');
    expect(h.pager.sent[0]?.text).toContain("address was already in use");
    expect(h.pager.sent[0]?.text).toContain("sign a new invitation");
    expect(h.pager.sent[0]?.text).not.toMatch(/@/);
    h.advance(60_000);
    const again = await reconcileDoors(folded(), h.deps);
    expect(h.pool.calls).toEqual([`create ${CAM_DOOR}`]);
    expect(h.pager.sent).toHaveLength(1);
    expect(again.rows).toContainEqual({ username: CAM_DOOR, record_sha256: SET_CAM, state: "address_taken" });
    h.pool.refuse.delete(CAM_DOOR);
    const made = await reconcileDoors(folded(), h.deps);
    expect(made.rows).toContainEqual({ username: CAM_DOOR, record_sha256: SET_CAM, state: "address_taken" });
    expect(made.records).toContainEqual({
      record_sha256: SET_CAM,
      authority: "gate",
      outcome: "refused",
      refusal: "GATE_DOOR_ADDRESS_TAKEN",
    });
    expect(h.pager.sent).toHaveLength(1);
  });

  it("keeps an unanswered refusal notice claimed across the next run", async () => {
    const h = harness();
    h.stage(SET_CAM, CAM);
    h.pool.refuse.set(CAM_DOOR, poolSays("CodeDeliveryFailureException"));
    h.pager.failNext = 1;
    await reconcileDoors(folded({ invites: [] }), h.deps);
    expect(h.pager.sent).toEqual([]);
    await reconcileDoors(folded({ invites: [] }), h.deps);
    expect(h.pager.sent).toEqual([]);
  });

  it("waits to tell a pager nobody confirmed, and tells it once it is confirmed", async () => {
    const h = harness({ pager: "unconfirmed" });
    h.stage(SET_CAM, CAM);
    h.pool.refuse.set(CAM_DOOR, poolSays("AliasExistsException"));
    await reconcileDoors(folded({ invites: [] }), h.deps);
    expect(h.pager.sent).toEqual([]);
    h.pager.mode = "confirmed";
    await reconcileDoors(folded({ invites: [] }), h.deps);
    expect(h.pager.sent).toHaveLength(1);
  });

  it("says a viewer in the hold has no sign-in, tells the pager, and journals no outcome for the waiting record", async () => {
    const h = harness();
    h.stage(SET_CAM, CAM);
    h.pool.refuse.set(CAM_DOOR, poolSays("AliasExistsException"));
    const out = await reconcileDoors(folded({ cam: false, invites: [], waiting: camWaiting("locked") }), h.deps);
    expect(out.rows).toContainEqual({ username: CAM_DOOR, record_sha256: SET_CAM, state: "address_taken" });
    expect(out.records).toEqual([]);
    expect(h.pager.sent.map((s) => s.subject)).toEqual([
      "Warden: a viewer is being added to your console",
      "Warden: a person could not be given a sign-in",
    ]);
  });

  it("gives one record one time: the notice and the Ledger print it, and the door is made by then", async () => {
    const h = harness();
    h.stage(SET_CAM, CAM);
    const waiting = camWaiting("locked").map((d) => ({ ...d, apply_at: T0 + 20 * 60_000 + 27_000 }));
    const state = folded({ cam: false, invites: [], waiting });
    await reconcileDoors(state, h.deps);
    expect(h.pager.sent[0]?.text).toContain(
      "They can read from 2027-04-04 00:21 UTC; their sign-in is mailed to them now.",
    );
    expect(h.pool.calls).toEqual([`create ${CAM_DOOR}`]);
    const reads = whenInWords(Date.parse("2027-04-04T00:21:00Z"));
    // The Ledger names the record's own time; when the viewer can read is Settings › People's, from the door rows.
    expect(statusWords(waiting[0] as DecisionView, T0)).toContain(`it applies at ${reads}`);
    expect(statusWords(waiting[0] as DecisionView, T0)).not.toContain("can read from");
  });

  it("removes a user the pool made before its mail failed and retains the refusal", async () => {
    const h = harness();
    h.stage(SET_CAM, CAM);
    h.pool.refuse.set(CAM_DOOR, poolSays("CodeDeliveryFailureException"));
    h.pool.makesThenRefuses.add(CAM_DOOR);
    const out = await reconcileDoors(folded({ invites: [] }), h.deps);
    expect(out.rows).toContainEqual({ username: CAM_DOOR, record_sha256: SET_CAM, state: "mail_failed" });
    expect(h.pool.users.has(CAM_DOOR)).toBe(false);
    h.pool.add(CAM_DOOR, "FORCE_CHANGE_PASSWORD");
    h.pool.refuse.delete(CAM_DOOR);
    const made = await reconcileDoors(folded({ invites: [] }), h.deps);
    expect(made.rows).toContainEqual({ username: CAM_DOOR, record_sha256: SET_CAM, state: "mail_failed" });
    expect(h.pool.users.has(CAM_DOOR)).toBe(true);
    expect(h.store.keys("gate/refusals/").some((key) => key.includes("door-mail-cleanup"))).toBe(true);
  });

  it.each(["replacement", "confirmation", "unchanged"])(
    "ties failed-delivery cleanup to its pending subject at deletion (%s)",
    async (race) => {
      const h = harness();
      h.stage(SET_CAM, CAM);
      h.pool.refuse.set(CAM_DOOR, poolSays("CodeDeliveryFailureException"));
      h.pool.makesThenRefuses.add(CAM_DOOR);
      const remove = h.pool.adminDeleteUser.bind(h.pool);
      h.pool.adminDeleteUser = (pool, name, pending) => {
        const first = h.pool.users.get(name);
        if (!first?.subject || !first.inviteMarker) throw Error("missing pending account");
        expect(pending).toEqual({ subject: first.subject, marker: first.inviteMarker });
        if (race === "replacement") h.pool.users.set(name, { ...first, subject: "replacement" });
        if (race === "confirmation") h.pool.users.set(name, { ...first, status: "CONFIRMED" });
        return remove(pool, name, pending);
      };
      const result = await reconcileDoors(folded({ invites: [] }), h.deps);
      expect(result.rows.find((r) => r.username === CAM_DOOR)?.state).toBe("mail_failed");
      expect(h.pool.users.has(CAM_DOOR)).toBe(race !== "unchanged");
    },
  );

  it.each(["pending", "confirmed"])(
    "replays failed create cleanup only while its own invitation is pending (%s)",
    async (status) => {
      const h = harness();
      h.stage(SET_CAM, CAM);
      h.pool.refuse.set(CAM_DOOR, poolSays("CodeDeliveryFailureException"));
      h.pool.makesThenRefuses.add(CAM_DOOR);
      const remove = h.pool.adminDeleteUser.bind(h.pool);
      h.pool.adminDeleteUser = () => Promise.reject(Error("temporarily unavailable"));
      await reconcileDoors(folded({ invites: [] }), h.deps);
      const account = h.pool.users.get(CAM_DOOR);
      if (!account) throw Error("missing newly created user");
      if (status === "confirmed") h.pool.users.set(CAM_DOOR, { ...account, status: "CONFIRMED" });
      h.pool.adminDeleteUser = remove;
      await reconcileDoors(folded({ invites: [] }), h.deps);
      expect(h.pool.users.has(CAM_DOOR)).toBe(status === "confirmed");
    },
  );

  it.each(["keeper", "viewer"])("keeps the %s account after a failed resend and on replay", async (kind) => {
    const h = harness();
    const keeper = kind === "keeper";
    const username = keeper ? BO_DOOR : CAM_DOOR;
    const state = folded({ cam: !keeper, invites: keeper ? [{ ...inviteBo, expires_ms: T0 + 30 * DAY }] : [] });
    h.stage(keeper ? INV_BO : SET_CAM, keeper ? BO : CAM);
    await reconcileDoors(state, h.deps);
    h.advance(TEMP_PASSWORD_MS + 1);
    const before = h.pool.users.get(username);
    h.pool.refuse.set(username, poolSays("CodeDeliveryFailureException"));
    for (let i = 0; i < 2; i++) {
      const result = await reconcileDoors(state, h.deps);
      expect(result.rows.find((row) => row.username === username)?.state).toBe("resend_failed");
      expect(h.pool.users.get(username)).toBe(before);
    }
    expect(h.pool.calls).not.toContain(`delete ${username}`);
  });

  it("retries an uncertain resend once despite an unrelated account update", async () => {
    const h = harness();
    h.stage(SET_CAM, CAM);
    const state = folded({ invites: [] });
    await reconcileDoors(state, h.deps);
    h.advance(TEMP_PASSWORD_MS + 1);
    h.pool.refuse.set(CAM_DOOR, new Error("lost reply"));
    const reconcile = async () =>
      (await reconcileDoors(state, h.deps)).rows.find((r) => r.username === CAM_DOOR)?.state;
    expect(await reconcile()).toBe("attempt_unknown");
    h.pool.add(CAM_DOOR, "FORCE_CHANGE_PASSWORD", h.deps.now());
    expect(await reconcile()).toBe("attempt_unknown");
    expect(await reconcile()).toBe("attempt_unknown");
    expect(h.pool.calls.filter((c) => c === `resend ${CAM_DOOR}`)).toHaveLength(2);
    expect(h.store.keys(`gate/door/resend/${SET_CAM}/`)).toEqual([]);
  });

  it("keeps each signed viewer invitation's resend budget on replay", async () => {
    const h = harness();
    const state = folded({ invites: [] });
    const next = "8".repeat(64);
    const fresh = { ...state, people_records: [{ email_hmac: H(CAM), body_sha256: next }] };
    h.stage(SET_CAM, CAM);
    h.stage(next, CAM);
    await reconcileDoors(state, h.deps);
    h.advance(TEMP_PASSWORD_MS + 1);
    h.pool.refuse.set(CAM_DOOR, new Error("lost reply"));
    const result = async (s: FoldState) =>
      (await reconcileDoors(s, h.deps)).rows.find((row) => row.username === CAM_DOOR)?.state;
    expect(await result(state)).toBe("attempt_unknown");
    expect(await result(state)).toBe("attempt_unknown");
    h.pool.refuse.clear();
    expect(await result(fresh)).toBe("resent");
    expect(await result(state)).toBe("attempt_unknown");
    expect(h.pool.calls.filter((c) => c === `resend ${CAM_DOOR}`)).toHaveLength(3);
  });

  it("retains the first cause and names an approver whose sign-in was refused", async () => {
    const h = harness();
    h.stage(SET_CAM, CAM);
    h.stage(INV_BO, BO);
    h.pool.add(OWNER_DOOR);
    h.pool.refuse.set(CAM_DOOR, poolSays("CodeDeliveryFailureException"));
    h.pool.refuse.set(BO_DOOR, poolSays("AliasExistsException"));
    await reconcileDoors(folded(), h.deps);
    h.pool.refuse.set(CAM_DOOR, poolSays("AliasExistsException"));
    await reconcileDoors(folded(), h.deps);
    const texts = h.pager.sent.map((s) => s.text);
    expect(texts).toHaveLength(2);
    expect(texts.filter((t) => t.includes('"Cam"'))).toHaveLength(1);
    expect(texts.filter((t) => t.includes('"Bo"') && t.includes("address was already in use"))).toHaveLength(1);
  });
});

describe("the pre-genesis door", () => {
  const awaiting = { ...foldWith(), status: "awaiting_genesis" } as FoldState;

  it("retries an owner pool configuration refusal and lets door reissue recover the invitation", async () => {
    const h = harness({ owner: ADA });
    h.pool.refuse.set(OWNER_DOOR, poolSays("InvalidEmailRoleAccessPolicyException"));
    expect(await reconcileDoors(awaiting, h.deps)).toMatchObject({
      rows: [{ state: "create_refused" }],
      refusals: [{ code: "GATE_DOOR_CREATE_REFUSED" }],
    });
    expect(await h.store.get("gate/door/owner-conflict.json")).toBeNull();
    // A box upgraded after a refused attempt can still have the old latch.
    await h.store.putIfAbsent(
      "gate/door/owner-conflict.json",
      Buffer.from("InvalidEmailRoleAccessPolicyException/create_refused"),
    );
    h.pool.refuse.delete(OWNER_DOOR);
    expect(await reconcileDoors(awaiting, h.deps)).toMatchObject({ rows: [{ state: "invited" }], refusals: [] });
    const aws = recordingAws({
      "cloudformation:DescribeStacks": () => ({
        Stacks: [
          {
            Outputs: [{ OutputKey: "UserPoolId", OutputValue: POOL }],
            Parameters: [{ ParameterKey: "FirstOperatorEmail", ParameterValue: ADA }],
          },
        ],
      }),
      "cognito-idp:AdminGetUser": ({ Username }) => {
        expect(Username).toBe(ADA);
        const user = h.pool.users.get(OWNER_DOOR);
        return { Username: user?.username, UserStatus: user?.status };
      },
      "cognito-idp:AdminCreateUser": async ({ UserPoolId, Username, MessageAction }) => {
        expect(MessageAction).toBe("RESEND");
        await h.pool.adminCreateUser(String(UserPoolId), String(Username), { resend: true });
        return {};
      },
    });
    expect((await reissueDoor(aws, ADA, async () => ({ kind: "pre_genesis" }))).ok).toBe(true);
    expect(h.pool.calls).toEqual([`create ${OWNER_DOOR}`, `create ${OWNER_DOOR}`, `resend ${OWNER_DOOR}`]);
  });

  it("creates exactly one door, wd-owner, keeps only its fingerprint, and never re-points it", async () => {
    const h = harness({ owner: ADA });
    const out = await reconcileDoors(awaiting, h.deps);
    expect(h.pool.calls).toEqual([`create ${OWNER_DOOR}`]);
    expect(out.rows).toEqual([{ username: OWNER_DOOR, record_sha256: null, state: "invited" }]);
    const held = h.store.keys("gate/door/");
    expect(held.sort()).toEqual(["gate/door/owner-invited.json", "gate/door/owner.json"]);
    expect(h.store.json("gate/door/owner.json")).toEqual({ v: 1, fingerprint: ownerFingerprint(ADA) });
    expect(JSON.stringify(h.store.json("gate/door/owner.json"))).not.toContain("@");

    const other = harness({ owner: BO });
    other.store.objects.set("gate/door/owner.json", h.store.objects.get("gate/door/owner.json") as never);
    const refused = await reconcileDoors(awaiting, other.deps);
    expect(other.pool.calls).toEqual([]);
    expect(refused.refusals.map((r) => r.code)).toEqual(["GATE_DOOR_ADDRESS_MISMATCH"]);
    expect(JSON.stringify(refused)).not.toMatch(/@/);
  });

  it("does nothing more for the same address, and creates no roster door before genesis", async () => {
    const h = harness({ owner: ADA });
    h.stage(INV_BO, BO);
    await reconcileDoors(awaiting, h.deps);
    await reconcileDoors(awaiting, h.deps);
    expect(h.pool.calls).toEqual([`create ${OWNER_DOOR}`]);
  });

  it("does nothing without an owner address", async () => {
    const h = harness({ owner: null });
    expect((await reconcileDoors(awaiting, h.deps)).rows).toEqual([
      { username: OWNER_DOOR, record_sha256: null, state: "no_address" },
    ]);
    expect(h.pool.calls).toEqual([]);
  });

  async function uncertainOwnerCreate(h: ReturnType<typeof harness>) {
    await h.store.putIfAbsent(sequenceKey("gate/door/attempts/create/owner-invited.json/", 1), Buffer.from("{}"));
    h.pool.add(OWNER_DOOR, "FORCE_CHANGE_PASSWORD", T0);
  }

  it.each(["create", "resend", "expired"] as const)("records %s only after Cognito accepts", async (path) => {
    const h = harness({ owner: ADA });
    const deps = { ...h.deps, ownerConsoleReady: async () => true };
    if (path === "resend") await uncertainOwnerCreate(h);
    if (path === "expired") {
      await reconcileDoors(awaiting, deps);
      h.advance(TEMP_PASSWORD_MS + 1);
      h.pool.calls.length = 0;
    }
    const marker =
      path === "expired"
        ? `gate/door/resend/${OWNER_DOOR}/1.json`
        : path === "resend"
          ? "gate/door/owner-acknowledged.json"
          : "gate/door/owner-invited.json";
    const verb = path === "create" ? "create" : "resend";
    h.pool.refuse.set(OWNER_DOOR, poolSays("TooManyRequestsException"));
    expect((await reconcileDoors(awaiting, deps)).rows[0]?.state).toBe("unread");
    expect(await h.store.get(marker)).toBeNull();
    h.pool.refuse.delete(OWNER_DOOR);
    await reconcileDoors(awaiting, deps);
    expect(await h.store.get(marker)).not.toBeNull();
    await reconcileDoors(awaiting, deps);
    expect(h.pool.calls).toEqual([`${verb} ${OWNER_DOOR}`, `${verb} ${OWNER_DOOR}`]);
  });

  it("accounts for every reconciliation site that can send a sign-in invitation", () => {
    const file = ts.createSourceFile(
      "door.ts",
      readFileSync(new URL("./door.ts", import.meta.url), "utf8"),
      ts.ScriptTarget.Latest,
    );
    const sites: string[] = [];
    function visit(node: ts.Node, parent: string) {
      const owner = ts.isFunctionDeclaration(node) ? (node.name?.text ?? parent) : parent;
      if (ts.isCallExpression(node)) {
        const target = node.expression;
        const name = ts.isPropertyAccessExpression(target)
          ? target.name.text
          : ts.isIdentifier(target)
            ? target.text
            : "";
        if (["sendDoor", "keepDoor", "adminCreateUser"].includes(name)) sites.push(`${owner} -> ${name}`);
      }
      ts.forEachChild(node, (child) => visit(child, owner));
    }
    visit(file, "");
    expect(sites.sort()).toEqual([
      "keepDoor -> sendDoor",
      "preGenesisDoor -> keepDoor",
      "preGenesisDoor -> sendDoor",
      "reconcileDoors -> keepDoor",
      "reconcileDoors -> sendDoor",
      "sendDoor -> adminCreateUser",
    ]);
  });
  const paths = [
    "owner create",
    "owner resend",
    "owner expired",
    "founder expired",
    "keeper create",
    "keeper expired",
    "viewer create",
    "viewer expired",
  ] as const;
  const outcomes = [
    "accepted",
    "throttle",
    "too many requests",
    "limit exceeded",
    "internal error",
    "service unavailable",
    "mail failure",
    "resource conflict",
    "alias conflict",
    "username conflict",
    "connect timeout",
    "lost before acceptance",
    "unclassified server error",
    "lost after acceptance",
  ] as const;
  it.each(paths.flatMap((path) => outcomes.map((outcome) => ({ path, outcome }))))(
    "reconciles $path after $outcome",
    async ({ path, outcome }) => {
      const founder = path === "founder expired";
      const owner = path.startsWith("owner") || founder;
      const keeper = path.startsWith("keeper");
      const create = path.endsWith("create");
      const expired = path.endsWith("expired");
      const h = harness({ owner: ADA });
      const deps = { ...h.deps, ownerConsoleReady: async () => true };
      const state = founder
        ? folded({ invites: [], cam: false })
        : owner
          ? awaiting
          : folded({ cam: !keeper, invites: keeper ? [{ ...inviteBo, expires_ms: T0 + 30 * DAY }] : [] });
      const user = owner ? OWNER_DOOR : keeper ? BO_DOOR : CAM_DOOR;
      const sha = owner ? null : keeper ? INV_BO : SET_CAM;
      if (!owner) {
        h.pool.add(OWNER_DOOR);
        h.stage(sha as string, keeper ? BO : CAM);
      }
      if (expired) {
        if (founder) h.pool.add(OWNER_DOOR, "FORCE_CHANGE_PASSWORD");
        await reconcileDoors(state, deps);
        h.advance(TEMP_PASSWORD_MS + 1);
      } else if (!create) await uncertainOwnerCreate(h);
      h.pool.calls.length = 0;
      const marker = expired
        ? `gate/door/resend/${sha ?? user}/1.json`
        : path === "owner resend"
          ? "gate/door/owner-acknowledged.json"
          : owner
            ? "gate/door/owner-invited.json"
            : `gate/refusals/${sha}.json`;
      const conflict = outcome.endsWith("conflict");
      const unknown = outcome.startsWith("lost") || outcome === "unclassified server error";
      const failures: Record<string, string> = {
        "alias conflict": "AliasExistsException",
        "username conflict": "UsernameExistsException",
        "resource conflict": "ResourceConflictException",
        throttle: "ThrottlingException",
        "too many requests": "TooManyRequestsException",
        "limit exceeded": "LimitExceededException",
        "internal error": "InternalErrorException",
        "mail failure": "CodeDeliveryFailureException",
      };
      const mail = outcome === "mail failure";
      const code = failures[outcome] ?? "ServiceUnavailableException";
      const status = outcome === "service unavailable" ? 503 : outcome === "internal error" ? 500 : 400;
      const failure =
        outcome === "connect timeout"
          ? new TransportError("deadline", "connection not established", "cognito-idp.eu-west-1.amazonaws.com", true)
          : outcome === "unclassified server error"
            ? new AwsError("cognito-idp", "AdminCreateUser", "server", 502, "Unrecognised", null)
            : unknown
              ? new Error("socket closed")
              : new AwsError("cognito-idp", "AdminCreateUser", errorKind(status, code), status, code, null);
      if (outcome !== "accepted") h.pool.refuse.set(user, failure);
      if (outcome === "lost after acceptance") h.pool.makesThenRefuses.add(user);
      const first = await reconcileDoors(state, deps);
      const row = first.rows.find((r) => r.username === user);
      const refusal = mail
        ? create
          ? "mail_failed"
          : "resend_failed"
        : outcome === "resource conflict"
          ? "identity_conflict"
          : outcome === "username conflict"
            ? "username_taken"
            : "address_taken";
      if (mail || conflict) {
        expect(row?.state).toBe(refusal);
        if (!owner && conflict) expect(first.refusals[0]?.detail).toContain("sign a new invitation");
        if (owner && mail) expect(first.refusals[0]?.detail).toContain("CodeDeliveryFailureException");
        if (owner && conflict) {
          const text = first?.refusals.map((r) => r.detail).join(" ");
          expect(text).toContain(failure instanceof AwsError ? failure.code : "");
          expect(text).toContain("confirm which username holds the original setup address");
          expect(text).toContain("warden door reissue <e-mail>");
          expect(text).not.toContain("admin-delete-user");
        }
      } else if (unknown) expect(row?.state).toBe("attempt_unknown");
      else if (outcome === "accepted") expect(row?.state).toBe(expired ? "resent" : "invited");
      else expect(row?.state).toBe("unread");
      if (!owner && create)
        expect((await h.store.get(`gate/door/created/${sha}.json`)) !== null).toBe(outcome === "accepted");
      const receipt = await h.store.get(marker);
      expect(receipt !== null).toBe(outcome === "accepted" || ((mail || conflict) && !owner && create));
      if (!conflict && !mail && outcome !== "accepted") {
        const attempts =
          h.store.keys("gate/door/attempts/").length +
          h.store.keys("gate/refusals/").filter((k) => k.includes("door-create")).length;
        expect(attempts).toBe(Number(unknown) + Number(path === "owner resend"));
      }
      h.pool.refuse.clear();
      h.advance(1000);
      const next = await reconcileDoors(state, deps);
      const nextRow = next.rows.find((r) => r.username === user);
      const observedCreate = outcome === "lost after acceptance" && create;
      const uncertainRecovery = path === "owner resend" && unknown;
      const again = !uncertainRecovery && outcome !== "accepted" && !mail && !conflict && (!observedCreate || owner);
      expect(h.pool.calls.length).toBe(again ? 2 : 1);
      if (conflict || mail) expect(nextRow?.state).toBe(refusal);
      else if (uncertainRecovery) expect(nextRow?.state).toBe("created_unconfirmed");
      else if (observedCreate && !owner) {
        expect(nextRow?.state).toBe("created_unconfirmed");
        expect(next.records.some((record) => record.record_sha256 === sha)).toBe(false);
        expect(await h.store.get(`gate/door/created/${sha}.json`)).toBeNull();
      } else {
        expect(nextRow?.state).toBe(expired || (owner && unknown && !create) ? "resent" : "invited");
        const proof = owner && unknown && create ? "gate/door/owner-acknowledged.json" : marker;
        expect(await h.store.get(proof)).not.toBeNull();
      }
      if (owner && unknown && again && !observedCreate) {
        const history = h.store.keys("gate/door/attempts/");
        if (create) expect(history.length).toBe(2);
        expect(history.map((k) => h.store.json(k))).toEqual([
          { v: 1, at_ms: deps.now() },
          { v: 1, at_ms: deps.now() - 1000 },
        ]);
      }
    },
  );

  it.each([false, true])("requires a resend reply after a lost owner create (old receipt: %s)", async (oldReceipt) => {
    const h = harness({ owner: ADA });
    const deps = { ...h.deps, ownerConsoleReady: async () => true };
    h.pool.refuse.set(OWNER_DOOR, new Error("reply lost"));
    expect((await reconcileDoors(awaiting, deps)).rows[0]?.state).toBe("attempt_unknown");
    h.pool.add(OWNER_DOOR, "FORCE_CHANGE_PASSWORD");
    h.pool.makesThenRefuses.add(OWNER_DOOR);
    if (oldReceipt)
      await h.store.putIfAbsent("gate/door/owner-invited.json", Buffer.from(JSON.stringify({ v: 1, at_ms: T0 })));
    expect((await reconcileDoors(awaiting, deps)).rows[0]?.state).toBe("attempt_unknown");
    expect(await h.store.get("gate/door/owner-acknowledged.json")).toBeNull();
    expect((await h.store.get("gate/door/owner-invited.json")) !== null).toBe(oldReceipt);
    h.pool.refuse.clear();
    expect((await reconcileDoors(awaiting, deps)).rows[0]?.state).toBe("created_unconfirmed");
    expect(await h.store.get("gate/door/owner-acknowledged.json")).toBeNull();
    expect(h.pool.calls).toEqual([`create ${OWNER_DOOR}`, `resend ${OWNER_DOOR}`]);
  });

  it("holds a conflicting existing owner identity until an administrator recovers it", async () => {
    const h = harness({ owner: BO });
    h.pool.add("WD-Owner", "FORCE_CHANGE_PASSWORD");
    const before = await reconcileDoors(awaiting, h.deps);
    expect(before.rows[0]?.state).toBe("address_taken");
    expect((await reconcileDoors(folded({ invites: [], cam: false }), h.deps)).rows[0]?.state).toBe("address_taken");
    h.pool.users.delete(OWNER_DOOR);
    expect((await reconcileDoors(awaiting, h.deps)).refusals).toEqual(before.refusals);
    expect(h.pool.calls).toEqual([]);
  });

  it.each(["initial", "expired"])("stops an uncertain %s owner resend after sign-in", async (path) => {
    const h = harness({ owner: ADA });
    const deps = { ...h.deps, ownerConsoleReady: async () => true };
    h.pool.add(OWNER_DOOR, "FORCE_CHANGE_PASSWORD");
    if (path === "expired") {
      await reconcileDoors(awaiting, deps);
      h.advance(TEMP_PASSWORD_MS + 1);
    } else await uncertainOwnerCreate(h);
    h.pool.refuse.set(OWNER_DOOR, new Error("no reply"));
    expect((await reconcileDoors(awaiting, deps)).rows[0]?.state).toBe("attempt_unknown");
    const count = h.pool.calls.length;
    h.pool.add(OWNER_DOOR, "CONFIRMED");
    expect((await reconcileDoors(awaiting, deps)).rows[0]?.state).toBe("open");
    expect(h.pool.calls).toHaveLength(count);
  });

  it.each([true, false])(
    "preserves the setup invitation across console startup (already healthy: %s)",
    async (healthy) => {
      const h = harness({ owner: ADA });
      h.pool.add(OWNER_DOOR, "FORCE_CHANGE_PASSWORD", T0);
      for (const ready of [healthy, true]) {
        const out = await reconcileDoors(awaiting, {
          ...h.deps,
          ownerConsoleReady: async () => ready,
        });
        expect(out.rows[0]?.state).toBe("invited");
        expect(DOOR_WORDS.states.invited).toBe("Invitation sent. First sign-in is pending.");
      }
      h.pool.add(OWNER_DOOR, "CONFIRMED");
      expect((await reconcileDoors(awaiting, h.deps)).rows[0]?.state).toBe("open");
      expect(h.pool.calls).toEqual([]);
    },
  );

  it("keeps the original invitation when the owner signs in while the console starts", async () => {
    const h = harness({ owner: ADA });
    h.pool.add(OWNER_DOOR, "CONFIRMED");
    for (const ready of [false, true]) {
      const result = await reconcileDoors(awaiting, { ...h.deps, ownerConsoleReady: async () => ready });
      expect(result.rows[0]?.state).toBe("open");
      expect(DOOR_WORDS.states.open).toBe("Account confirmed.");
    }
    expect(h.pool.calls).toEqual([]);
  });

  it("keeps an existing founder's unexpired invitation after genesis", async () => {
    const h = harness({ owner: ADA });
    h.pool.add("WD-Owner", "FORCE_CHANGE_PASSWORD", T0);
    h.advance(3 * DAY);
    const out = await reconcileDoors(folded({ invites: [], cam: false }), h.deps);
    expect(out.rows).toEqual([{ username: OWNER_DOOR, record_sha256: null, state: "invited" }]);
    expect(h.pool.calls).toEqual([]);
  });
});

describe("the bell runs the door", () => {
  it("journals door rows and the mismatch refusal with the record, and no address", async () => {
    const h = harness();
    h.stage(INV_BO, "mallory@example.com");
    const deps: ReconcileDeps = {
      store: h.store,
      now: h.deps.now,
      fold: () => Promise.resolve(folded({ cam: false })),
      homeRegion: "eu-west-1",
      stacks: [],
      live: () => Promise.resolve(null),
      plan: () => Promise.reject(new Error("no plan")),
      apply: () => Promise.reject(new Error("no apply")),
      derivers: [],
      door: h.deps,
    };
    await reconcile(deps);
    const [key] = h.store.keys("gate/reconcile/");
    const j = h.store.json(key as string) as {
      records: unknown[];
      refusals: { code: string }[];
      doors: unknown[];
      plans: JournalPlan[];
    };
    expect(j.records).toContainEqual({
      record_sha256: INV_BO,
      authority: "gate",
      outcome: "refused",
      refusal: "GATE_DOOR_ADDRESS_MISMATCH",
    });
    expect(j.refusals.map((r) => r.code)).toContain("GATE_DOOR_ADDRESS_MISMATCH");
    expect(j.doors).toContainEqual({ username: BO_DOOR, record_sha256: INV_BO, state: "mismatch" });
    expect(JSON.stringify(j)).not.toMatch(/@/);
  });
});

describe("no address in any template or parameter", () => {
  const ROOT = fileURLToPath(new URL("../..", import.meta.url));
  const templates = readdirSync(join(ROOT, "infra/cloudformation")).filter((f) => f.endsWith(".yaml"));

  it("creates no roster door as a template resource: the one UserPoolUser is the pre-genesis wd-owner", () => {
    const users: string[] = [];
    for (const f of templates) {
      const text = readFileSync(join(ROOT, "infra/cloudformation", f), "utf8");
      for (const m of text.matchAll(/Type: AWS::Cognito::UserPoolUser[\s\S]*?Username: ([^\n]+)/g))
        users.push(`${f} ${m[1]}`);
    }
    // This one is in the gate's pre-genesis door; no other may appear.
    expect(users).toEqual(["wardensec-edge.yaml wd-owner"]);
  });

  it("names people by wd- usernames in a pool that signs in by an e-mail alias", () => {
    const base = readFileSync(join(ROOT, "infra/cloudformation/wardensec-base.yaml"), "utf8");
    expect(base).toMatch(/AliasAttributes: \[email\]/);
    expect(base).not.toMatch(/UsernameAttributes:/);
  });
});
