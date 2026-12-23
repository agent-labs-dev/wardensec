import { describe, expect, it } from "vitest";
import type { Json } from "../../authority/kernel/strictjson.js";
import { inverseCommands } from "../../cli/defend-undo.js";
import { type ShareApi, shareHand } from "../hands/ec2-share.js";
import { ACT12_MARK } from "../judge/plan.js";
import { executeAccepted } from "../reconcile.js";
import { type RevertContext, revertDue, revertNow } from "../revert.js";
import { ACT_START, actLedger } from "../testing/__fixtures__/act-ledger.js";
import { type ConfirmCall, judgeCall, type TrailEvent } from "../trail-confirm.js";
import { actionOf, STEP_OPS } from "./table.js";
import {
  isOutside,
  outsideOf,
  RESHARE_TASK,
  readShares,
  reshareTaskWords,
  type ShareEntry,
  type ShareEstate,
  shareChangeConforms,
  UNSHARE_TAG,
} from "./unshare.js";

// Snapshot and image unshare. Tag first, remove exactly the outside part of the share, check CloudTrail exactly; at the
// box's end the act does not re-share: it leaves the keeper task "re-share yourself if it was intended". Re-sharing
// early is a keeper's signed, critical revert.

type Obj = { [k: string]: Json };
const ACCOUNT = "444455556666";
const OUTSIDE = "999988887777";
const ORG = "arn:aws:organizations::111111111111:organization/o-abcdefghij";
const OTHER_ORG = "arn:aws:organizations::222222222222:organization/o-zzzzzzzzzz";
const OWN_OU = "arn:aws:organizations::111111111111:ou/o-abcdefghij/ou-ab12-abcdefgh";
const ESTATE: ShareEstate = { accounts: new Set([ACCOUNT]), organization_id: "o-abcdefghij" };
const SNAP = "snap-0123456789abcdef0";
const SNAP_ARN = `arn:aws:ec2:eu-west-1::snapshot/${SNAP}`;
const IMAGE = "ami-0123456789abcdef0";
const IMAGE_ARN = `arn:aws:ec2:eu-west-1::image/${IMAGE}`;
const SESSION: Obj = {
  role_arn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Defend-Act`,
  session_name: "wd-a-0123456789abcdef0123456789abcdef",
  source_identity: "wd-defend-0123456789abcdef0123456789abcdef",
  access_key_id: "ASIAEXAMPLEEXAMPLE02",
  mode: "act",
  expires: "2026-10-19T12:15:00Z",
};

describe("what is outside", () => {
  it("an account outside the estate, the all group, another organization; never the estate's own", () => {
    const shares: ShareEntry[] = [
      { userId: ACCOUNT },
      { userId: OUTSIDE },
      { group: "all" },
      { organizationArn: ORG },
      { organizationArn: OTHER_ORG },
      { organizationalUnitArn: OWN_OU },
    ];
    expect(outsideOf(shares, ESTATE)).toEqual([{ userId: OUTSIDE }, { group: "all" }, { organizationArn: OTHER_ORG }]);
    // With no organisation known, an organisation share is outside: proof or silence.
    expect(isOutside({ organizationArn: ORG }, { ...ESTATE, organization_id: null })).toBe(true);
  });

  it("reads only exactly-one-member entries of the closed shapes, once each", () => {
    expect(readShares([{ userId: OUTSIDE }, { group: "all" }], "snapshot")).toEqual([
      { userId: OUTSIDE },
      { group: "all" },
    ]);
    expect(readShares([{ group: "everyone" }], "snapshot")).toBeNull();
    expect(readShares([{ userId: OUTSIDE, group: "all" }], "snapshot")).toBeNull();
    expect(readShares([{ organizationArn: ORG }], "snapshot")).toBeNull(); // a snapshot has no organisation share
    expect(readShares([{ organizationArn: ORG }], "image")).toEqual([{ organizationArn: ORG }]);
    expect(readShares([{ userId: OUTSIDE }, { userId: OUTSIDE }], "snapshot")).toBeNull();
  });
});

describe("the CloudTrail check", () => {
  const prior = { Shares: [], Removed: [{ userId: OUTSIDE }, { group: "all" }] } as unknown as Json;
  const event = (change: Obj, extra: Obj = {}) =>
    new Map<string, Json>(
      Object.entries({
        snapshotId: SNAP,
        attributeType: "CREATE_VOLUME_PERMISSION",
        createVolumePermission: change,
        ...extra,
      }),
    );
  const items = (xs: Obj[]) => ({ items: xs });

  it("confirms a removal of exactly the recorded outside entries, in any order", () => {
    expect(
      shareChangeConforms(
        "unshare_snapshot",
        event({ remove: items([{ group: "all" }, { userId: OUTSIDE }]) }),
        SNAP_ARN,
        prior,
      ),
    ).toBe(true);
  });

  it("is a deviation for any other change: another account, an add, another target, an extra field", () => {
    expect(
      shareChangeConforms("unshare_snapshot", event({ remove: items([{ userId: OUTSIDE }]) }), SNAP_ARN, prior),
    ).toBe(false);
    expect(
      shareChangeConforms(
        "unshare_snapshot",
        event({ remove: items([{ userId: OUTSIDE }, { group: "all" }, { userId: ACCOUNT }]) }),
        SNAP_ARN,
        prior,
      ),
    ).toBe(false);
    expect(
      shareChangeConforms(
        "unshare_snapshot",
        event({ add: items([{ userId: OUTSIDE }, { group: "all" }]) }),
        SNAP_ARN,
        prior,
      ),
    ).toBe(false);
    expect(
      shareChangeConforms(
        "unshare_snapshot",
        event({ remove: items([{ userId: OUTSIDE }, { group: "all" }]) }),
        `arn:aws:ec2:eu-west-1::snapshot/snap-0123456789abcdef9`,
        prior,
      ),
    ).toBe(false);
    expect(
      shareChangeConforms(
        "unshare_snapshot",
        event({ remove: items([{ userId: OUTSIDE }, { group: "all" }]) }, { userId: [OUTSIDE] }),
        SNAP_ARN,
        prior,
      ),
    ).toBe(false);
    expect(
      shareChangeConforms(
        "unshare_snapshot",
        event({ remove: items([{ userId: OUTSIDE }, { group: "all" }]) }),
        SNAP_ARN,
        { Removed: [] },
      ),
    ).toBe(false);
  });

  it("confirms a re-share only as an add of exactly what was removed", () => {
    expect(
      shareChangeConforms(
        "reshare_snapshot",
        event({ add: items([{ userId: OUTSIDE }, { group: "all" }]) }),
        SNAP_ARN,
        prior,
      ),
    ).toBe(true);
    expect(
      shareChangeConforms(
        "reshare_snapshot",
        event({ remove: items([{ userId: OUTSIDE }, { group: "all" }]) }),
        SNAP_ARN,
        prior,
      ),
    ).toBe(false);
  });
});

describe("the rows", () => {
  it("tag first, then unshare; never re-share at the box's end; re-share only on a signed revert", () => {
    for (const id of ["aws.ec2.snapshot.unshare", "aws.ec2.image.unshare"]) {
      const a = actionOf(id);
      if (a === null) throw new Error(id);
      expect(a.apply.steps[0]?.startsWith("tag_"), id).toBe(true);
      expect(a.apply.steps[1]?.startsWith("unshare_"), id).toBe(true);
      expect(a.box_end, id).toBe("keeper_task");
      expect(a.hold.key, id).toBe(UNSHARE_TAG);
      const reshare = a.apply.inverse.find((op) => op.startsWith("reshare_"));
      expect(reshare === undefined ? undefined : STEP_OPS[reshare].signed_only, id).toBe(true);
    }
  });
});

// ---- The box's end and the early revert, through the real ledger, reconciliation, revert engine and share hand. ----

class FakeShares implements ShareApi {
  shares: ShareEntry[] = [{ userId: ACCOUNT }, { userId: OUTSIDE }, { group: "all" }];
  tags = new Map<string, string>();
  readonly modifies: { change: string; entries: readonly ShareEntry[]; dry: boolean }[] = [];
  describeSnapshotSharing() {
    return Promise.resolve([...this.shares]);
  }
  describeImageSharing() {
    return Promise.resolve([...this.shares]);
  }
  describeResourceTags() {
    return Promise.resolve([...this.tags].map(([key, value]) => ({ key, value })));
  }
  #modify(change: "add" | "remove", entries: readonly ShareEntry[], o?: { dryRun?: boolean }) {
    this.modifies.push({ change, entries, dry: o?.dryRun === true });
    if (o?.dryRun === true) return Promise.resolve({ dryRun: "passed" as const, requestId: "req-dry" });
    const k = (e: ShareEntry) => JSON.stringify(e);
    const drop = new Set(entries.map(k));
    this.shares = change === "remove" ? this.shares.filter((e) => !drop.has(k(e))) : [...this.shares, ...entries];
    return Promise.resolve({ dryRun: "no" as const, requestId: "req-1" });
  }
  modifySnapshotSharing(
    _id: string,
    change: "add" | "remove",
    entries: readonly ShareEntry[],
    o?: { dryRun?: boolean },
  ) {
    return this.#modify(change, entries, o);
  }
  modifyImageSharing(_id: string, change: "add" | "remove", entries: readonly ShareEntry[], o?: { dryRun?: boolean }) {
    return this.#modify(change, entries, o);
  }
  createTags(_ids: readonly string[], tags: readonly { key: string; value: string }[]) {
    for (const t of tags) this.tags.set(t.key, t.value);
    return Promise.resolve({ dryRun: "no" as const, requestId: "req-t" });
  }
  deleteTags(_ids: readonly string[], tags: readonly { key: string; value?: string }[]) {
    for (const t of tags) if (t.value === undefined || this.tags.get(t.key) === t.value) this.tags.delete(t.key);
    return Promise.resolve({ dryRun: "no" as const, requestId: "req-u" });
  }
}

const FORWARD: Obj[] = [
  {
    i: 0,
    op: "tag_snapshot",
    account: ACCOUNT,
    region: "eu-west-1",
    resource_arn: SNAP_ARN,
    params: { Key: UNSHARE_TAG, Value: ACT12_MARK },
  },
  {
    i: 1,
    op: "unshare_snapshot",
    account: ACCOUNT,
    region: "eu-west-1",
    resource_arn: SNAP_ARN,
    params: { Attribute: "createVolumePermission", Remove: "outside" },
  },
];

async function unshared() {
  const fake = new FakeShares();
  const L = await actLedger(
    FORWARD,
    (clock) =>
      shareHand({ reader: () => fake, writer: () => fake, estate: () => Promise.resolve(ESTATE), ...clock }) as never,
    { inverse_rule: "reshare_signed_only", session: SESSION },
  );
  await executeAccepted(
    { ledger: await L.open(), hands: L.hands, now: L.clock.now, mayStartEffect: () => true },
    L.accepted,
  );
  const ctx = async (): Promise<RevertContext> => ({
    ledger: await L.open(),
    hands: L.hands,
    now: L.clock.now,
    mayStartEffect: () => true,
    renewalPending: () => Promise.resolve(false),
    foreignWrites: () => Promise.resolve("none"),
  });
  return { fake, L, ctx };
}

describe("an unshare at work", () => {
  it("tags, then removes exactly the outside part and keeps the estate's own share", async () => {
    const { fake } = await unshared();
    expect(fake.tags.get(UNSHARE_TAG)).toMatch(/^[0-9a-f]{12}$/);
    expect(fake.shares).toEqual([{ userId: ACCOUNT }]);
    expect(fake.modifies).toEqual([{ change: "remove", entries: [{ userId: OUTSIDE }, { group: "all" }], dry: false }]);
  });

  it("releases only the owned tag after an unrelated write and leaves the share for a keeper", async () => {
    const { fake, L, ctx } = await unshared();
    L.clock.advance(3_601_000);
    const result = await revertDue(
      { ...(await ctx()), foreignWrites: () => Promise.resolve("some") },
      L.entries() as never,
    );
    expect(result).toMatchObject({ reverted: 1, held: 0, failed: 0, tasks: [{ code: RESHARE_TASK }] });
    expect(fake.tags.has(UNSHARE_TAG)).toBe(false);
    expect(fake.modifies.some((m) => m.change === "add")).toBe(false);
  });

  it("at the box's end removes only its own tag, never re-shares, and leaves the keeper task", async () => {
    const { fake, L, ctx } = await unshared();
    L.clock.set(Date.parse("2026-10-19T13:00:00Z") + 1_000);
    const r = await revertDue(await ctx(), L.entries() as never);
    expect(r.reverted).toBe(1);
    expect(fake.shares).toEqual([{ userId: ACCOUNT }]);
    expect(fake.modifies.filter((m) => m.change === "add")).toEqual([]);
    expect(fake.tags.has(UNSHARE_TAG)).toBe(false);
    expect(L.kinds().filter((k) => k.startsWith("reverted"))).toHaveLength(1);
    expect(L.kinds().some((k) => k.includes("reshare_snapshot"))).toBe(false);
    expect(r.tasks.map((t) => [t.code, t.left.op, t.since_ms])).toEqual([
      [RESHARE_TASK, "reshare_snapshot", ACT_START],
    ]);
    expect(reshareTaskWords("snapshot", ACT_START)).toBe(
      "Warden removed this snapshot's outside share on 2026-10-19; re-share it yourself if it was intended.",
    );
    // The item has ended: a later sweep leaves nothing more.
    const again = await revertDue(await ctx(), L.entries() as never);
    expect(again.due).toBe(0);
  });

  it("a revert Defend starts itself never re-shares; only a keeper's signed early revert does, exactly", async () => {
    const a = await unshared();
    expect(await revertNow(await a.ctx(), a.L.entries() as never, a.L.act_hash)).toBe(true);
    expect(a.fake.shares).toEqual([{ userId: ACCOUNT }]);
    expect(a.fake.tags.has(UNSHARE_TAG)).toBe(false);

    const b = await unshared();
    expect(await revertNow(await b.ctx(), b.L.entries() as never, b.L.act_hash, { signed: true })).toBe(true);
    expect(b.fake.modifies.at(-1)).toEqual({
      change: "add",
      entries: [{ userId: OUTSIDE }, { group: "all" }],
      dry: false,
    });
    expect(b.fake.shares).toEqual([{ userId: ACCOUNT }, { userId: OUTSIDE }, { group: "all" }]);
    expect(b.fake.tags.has(UNSHARE_TAG)).toBe(false);
  });
});

describe("the image row", () => {
  it("removes an outside organization's launch permission and keeps the estate's own unit", async () => {
    const fake = new FakeShares();
    fake.shares = [{ organizationalUnitArn: OWN_OU }, { organizationArn: OTHER_ORG }];
    const L = await actLedger(
      [
        { ...FORWARD[0], op: "tag_image", resource_arn: IMAGE_ARN } as Obj,
        {
          ...FORWARD[1],
          op: "unshare_image",
          resource_arn: IMAGE_ARN,
          params: { Attribute: "launchPermission", Remove: "outside" },
        } as Obj,
      ],
      (clock) =>
        shareHand({ reader: () => fake, writer: () => fake, estate: () => Promise.resolve(ESTATE), ...clock }) as never,
      { inverse_rule: "reshare_signed_only", session: SESSION },
    );
    await executeAccepted(
      { ledger: await L.open(), hands: L.hands, now: L.clock.now, mayStartEffect: () => true },
      L.accepted,
    );
    expect(fake.shares).toEqual([{ organizationalUnitArn: OWN_OU }]);
    void IMAGE;
  });
});

describe("the CloudTrail confirmation of an unshare", () => {
  const act_hash = "a".repeat(64);
  const KEY = "ASIAEXAMPLEEXAMPLE09";
  const prior = { Shares: [], Removed: [{ userId: OUTSIDE }, { group: "all" }] } as unknown as Json;
  const unshare: Obj = {
    item: 0,
    step: 1,
    op: "unshare_snapshot",
    account: ACCOUNT,
    region: "eu-west-1",
    resource_arn: SNAP_ARN,
    params: { Attribute: "createVolumePermission", Remove: "outside" },
    session: { access_key_id: KEY, mode: "act" },
  };
  const c: ConfirmCall = { act_hash, kind: "applied", call: unshare, intent: { ...unshare, recorded_prior: prior } };
  const event = (items: Obj[]): TrailEvent => {
    const rec = {
      eventSource: "ec2.amazonaws.com",
      eventName: "ModifySnapshotAttribute",
      readOnly: false,
      userIdentity: { accessKeyId: KEY, sessionContext: { sourceIdentity: `wd-defend-${act_hash.slice(0, 32)}` } },
      requestParameters: {
        snapshotId: SNAP,
        attributeType: "CREATE_VOLUME_PERMISSION",
        createVolumePermission: { remove: { items } },
      },
    };
    return {
      eventName: rec.eventName,
      eventSource: rec.eventSource,
      readOnly: "false",
      accessKeyId: KEY,
      cloudTrailEvent: JSON.stringify(rec),
    };
  };

  it("confirms exactly the recorded removal and calls any other list a deviation", () => {
    expect(judgeCall(c, [event([{ userId: OUTSIDE }, { group: "all" }])])).toBe("confirmed");
    expect(judgeCall(c, [event([{ userId: OUTSIDE }, { group: "all" }, { userId: ACCOUNT }])])).toBe("deviation");
    expect(judgeCall(c, [event([{ group: "all" }])])).toBe("deviation");
  });
});

describe("the printed undo", () => {
  it("re-shares exactly what was removed, by the person's own session", () => {
    const d = {
      item: 0,
      step: 1,
      op: "reshare_snapshot",
      account: ACCOUNT,
      region: "eu-west-1",
      resource_arn: SNAP_ARN,
      params: {},
      recorded_prior: { Shares: [], Removed: [{ userId: OUTSIDE }, { group: "all" }] } as unknown as Json,
    };
    expect(inverseCommands(d, "1c154ab822a1")).toEqual({
      lines: [
        `aws ec2 modify-snapshot-attribute --region 'eu-west-1' --snapshot-id ${SNAP} --attribute createVolumePermission --create-volume-permission 'Add=[{UserId=${OUTSIDE}},{Group=all}]'`,
      ],
    });
    expect(
      inverseCommands({ ...d, recorded_prior: { Removed: [{ userId: "x'; rm" }] } }, "1c154ab822a1"),
    ).toHaveProperty("why");
  });
});
