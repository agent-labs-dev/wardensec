import {
  DescribeImageAttributeCommand,
  DescribeSnapshotAttributeCommand,
  DescribeTagsCommand,
  EC2Client,
  ModifyImageAttributeCommand,
  ModifySnapshotAttributeCommand,
} from "@aws-sdk/client-ec2";
import { describe, expect, it } from "vitest";
import type { Json } from "../../authority/kernel/strictjson.js";
import type { Transport } from "../../awslite/http.js";
import { type Ec2Client, ec2Client } from "../../awslite/svc/ec2.js";
import {
  awsliteRequest,
  Fake,
  REQUEST_ID,
  sdkConfig,
  sdkRequest,
  serviceOptions,
  xmlAnswer,
} from "../../testing/__fixtures__/awslite-fake.js";
import type { ShareEntry } from "../actions/unshare.js";
import { UNSHARE_TAG } from "../actions/unshare.js";
import { ACT12_MARK } from "../judge/plan.js";
import { type ShareApi, shareHand } from "./ec2-share.js";

// The share hand and the EC2 calls it makes. The request bytes of every share call are what the SDK sends; the unshare
// removes exactly the recorded outside part, its dry run is EC2's own DryRun, the re-share adds back exactly what was
// removed, and nothing is written when the effect is already in place.

type Obj = { [k: string]: Json };
const ACCOUNT = "444455556666";
const OUTSIDE = "999988887777";
const SNAP = "snap-0123456789abcdef0";
const IMAGE = "ami-0123456789abcdef0";
const SNAP_ARN = `arn:aws:ec2:eu-west-1::snapshot/${SNAP}`;
const IMAGE_ARN = `arn:aws:ec2:eu-west-1::image/${IMAGE}`;
const ACT = "1c154ab822a1".padEnd(64, "0");
const ESTATE = { accounts: new Set([ACCOUNT]), organization_id: null };

// The awslite client is the hand's API, unchanged.
const _assignable: ShareApi = {} as Ec2Client;
void _assignable;

const ec2Sdk = () => new EC2Client(sdkConfig());
const ec2 = (t: Transport) => ec2Client(serviceOptions(t));
const ec2Xml = (op: string, inner: string) =>
  `<${op}Response xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><requestId>${REQUEST_ID}</requestId>${inner}</${op}Response>`;
const answer = (op: string, inner: string) => ec2(new Fake(() => xmlAnswer(ec2Xml(op, inner))).transport);

describe("the share calls send what the SDK sends", () => {
  const cases: [string, () => Promise<unknown>, () => Promise<unknown>][] = [
    [
      "DescribeSnapshotAttribute",
      () =>
        sdkRequest(
          ec2Sdk(),
          new DescribeSnapshotAttributeCommand({ Attribute: "createVolumePermission", SnapshotId: SNAP }),
        ),
      () => awsliteRequest((t) => ec2(t).describeSnapshotSharing(SNAP)),
    ],
    [
      "DescribeImageAttribute",
      () => sdkRequest(ec2Sdk(), new DescribeImageAttributeCommand({ Attribute: "launchPermission", ImageId: IMAGE })),
      () => awsliteRequest((t) => ec2(t).describeImageSharing(IMAGE)),
    ],
    [
      "DescribeTags",
      () => sdkRequest(ec2Sdk(), new DescribeTagsCommand({ Filters: [{ Name: "resource-id", Values: [SNAP] }] })),
      () => awsliteRequest((t) => ec2(t).describeResourceTags(SNAP)),
    ],
    [
      "ModifySnapshotAttribute remove, dry run",
      () =>
        sdkRequest(
          ec2Sdk(),
          new ModifySnapshotAttributeCommand({
            Attribute: "createVolumePermission",
            CreateVolumePermission: { Remove: [{ UserId: OUTSIDE }, { Group: "all" }] },
            DryRun: true,
            SnapshotId: SNAP,
          }),
        ),
      () =>
        awsliteRequest((t) =>
          ec2(t).modifySnapshotSharing(SNAP, "remove", [{ userId: OUTSIDE }, { group: "all" }], { dryRun: true }),
        ),
    ],
    [
      "ModifyImageAttribute add",
      () =>
        sdkRequest(
          ec2Sdk(),
          new ModifyImageAttributeCommand({
            Attribute: "launchPermission",
            ImageId: IMAGE,
            LaunchPermission: { Add: [{ UserId: OUTSIDE }] },
          }),
        ),
      () => awsliteRequest((t) => ec2(t).modifyImageSharing(IMAGE, "add", [{ userId: OUTSIDE }])),
    ],
  ];
  for (const [name, sdk, lite] of cases) {
    it(name, async () => {
      expect(await lite()).toEqual(await sdk());
    });
  }

  it("refuses an entry off its shape, a repeated one, and an organization share on a snapshot", async () => {
    const c = ec2(new Fake(() => xmlAnswer(ec2Xml("ModifySnapshotAttribute", "<return>true</return>"))).transport);
    await expect(c.modifySnapshotSharing(SNAP, "remove", [{ userId: "12" }])).rejects.toThrow();
    await expect(c.modifySnapshotSharing(SNAP, "remove", [{ group: "all" }, { group: "all" }])).rejects.toThrow();
    await expect(
      c.modifySnapshotSharing(SNAP, "remove", [
        { organizationArn: "arn:aws:organizations::111111111111:organization/o-abcdefghij" },
      ]),
    ).rejects.toThrow();
    await expect(c.modifySnapshotSharing(SNAP, "remove", [])).rejects.toThrow();
  });

  it("reads the share list, and an answer about another snapshot is malformed", async () => {
    const list = `<createVolumePermission><item><userId>${OUTSIDE}</userId></item><item><group>all</group></item></createVolumePermission>`;
    expect(
      await answer("DescribeSnapshotAttribute", `<snapshotId>${SNAP}</snapshotId>${list}`).describeSnapshotSharing(
        SNAP,
      ),
    ).toEqual([{ userId: OUTSIDE }, { group: "all" }]);
    await expect(
      answer(
        "DescribeSnapshotAttribute",
        `<snapshotId>snap-0123456789abcdef9</snapshotId>${list}`,
      ).describeSnapshotSharing(SNAP),
    ).rejects.toThrow();
    expect(
      await answer("DescribeSnapshotAttribute", `<snapshotId>${SNAP}</snapshotId>`).describeSnapshotSharing(SNAP),
    ).toEqual([]);
  });

  it("passes a dry run only as EC2's DryRunOperation", async () => {
    const refused = `<Response><Errors><Error><Code>DryRunOperation</Code><Message>Request would have succeeded.</Message></Error></Errors><RequestID>${REQUEST_ID}</RequestID></Response>`;
    const c = ec2(new Fake(() => xmlAnswer(refused, 412)).transport);
    expect((await c.modifySnapshotSharing(SNAP, "remove", [{ userId: OUTSIDE }], { dryRun: true })).dryRun).toBe(
      "passed",
    );
  });
});

// ---- The hand over an in-memory snapshot. ----------------------------------------------------------------------

function world(shares: ShareEntry[]) {
  const s = { shares: [...shares], tags: new Map<string, string>(), writes: [] as string[] };
  const api: ShareApi = {
    describeSnapshotSharing: () => Promise.resolve([...s.shares]),
    describeImageSharing: () => Promise.resolve([...s.shares]),
    describeResourceTags: () => Promise.resolve([...s.tags].map(([key, value]) => ({ key, value }))),
    modifySnapshotSharing: (_id, change, entries, o) => {
      s.writes.push(`${o?.dryRun === true ? "dry-" : ""}${change}:${entries.map((e) => JSON.stringify(e)).join(",")}`);
      // The client answers a dry run EC2 refused with DryRunOperation as passed (ec2.ts `write`).
      if (o?.dryRun === true) return Promise.resolve({ dryRun: "passed", requestId: "d" });
      const keys = new Set(entries.map((e) => JSON.stringify(e)));
      s.shares = change === "remove" ? s.shares.filter((e) => !keys.has(JSON.stringify(e))) : [...s.shares, ...entries];
      return Promise.resolve({ dryRun: "no", requestId: "r" });
    },
    modifyImageSharing: () => Promise.reject(new Error("not an image")),
    createTags: (_ids, tags) => {
      s.writes.push("tag");
      for (const t of tags) s.tags.set(t.key, t.value);
      return Promise.resolve({ dryRun: "no", requestId: "t" });
    },
    deleteTags: (_ids, tags) => {
      s.writes.push("untag");
      for (const t of tags) if (s.tags.get(t.key) === t.value) s.tags.delete(t.key);
      return Promise.resolve({ dryRun: "no", requestId: "u" });
    },
  };
  let t = 0;
  const hand = shareHand({
    reader: () => api,
    writer: () => api,
    estate: () => Promise.resolve(ESTATE),
    now: () => t,
    sleep: (ms) => {
      t += ms;
      return Promise.resolve();
    },
  });
  return { s, hand };
}

const call = (op: string, params: Obj, recorded_prior?: Json): Obj => ({
  item: 0,
  step: op.startsWith("tag") ? 0 : 1,
  op,
  account: ACCOUNT,
  region: "eu-west-1",
  resource_arn: SNAP_ARN,
  params,
  ...(recorded_prior === undefined ? {} : { recorded_prior }),
});

describe("the share hand", () => {
  it("records the share and its outside part, then removes exactly that part, once", async () => {
    const { s, hand } = world([{ userId: ACCOUNT }, { userId: OUTSIDE }, { group: "all" }]);
    expect(await hand.call(ACT, call("tag_snapshot", { Key: UNSHARE_TAG, Value: ACT12_MARK }))).toMatchObject({
      outcome: "ok",
    });
    expect(s.tags.get(UNSHARE_TAG)).toBe(ACT.slice(0, 12));
    const draft = call("unshare_snapshot", { Attribute: "createVolumePermission", Remove: "outside" });
    const prior = await hand.prior(ACT, draft as never);
    expect(prior).toEqual({
      Shares: [{ userId: ACCOUNT }, { userId: OUTSIDE }, { group: "all" }],
      Removed: [{ userId: OUTSIDE }, { group: "all" }],
    });
    const c = call("unshare_snapshot", draft.params as Obj, prior);
    expect(await hand.dryRun(ACT, c)).toBe("would_succeed");
    expect(await hand.call(ACT, c)).toMatchObject({ outcome: "ok" });
    expect(s.shares).toEqual([{ userId: ACCOUNT }]);
    expect(await hand.call(ACT, c)).toEqual({ outcome: "already" });
    expect(await hand.observe(ACT, c)).toBe("effect");
    expect(await hand.readBack(ACT, [call("tag_snapshot", { Key: UNSHARE_TAG, Value: ACT12_MARK }), c])).toBe(true);
    expect(s.writes).toEqual([
      "tag",
      `dry-remove:{"userId":"${OUTSIDE}"},{"group":"all"}`,
      `remove:{"userId":"${OUTSIDE}"},{"group":"all"}`,
    ]);
  });

  it("an entry added after the record is not touched; the Modify waits for its own hold tag", async () => {
    const { s, hand } = world([{ userId: OUTSIDE }]);
    const prior = { Shares: [{ userId: OUTSIDE }], Removed: [{ userId: OUTSIDE }] } as unknown as Json;
    const c = call("unshare_snapshot", { Attribute: "createVolumePermission", Remove: "outside" }, prior);
    expect(await hand.call(ACT, c)).toEqual({ outcome: "HoldTagMissing" });
    s.tags.set(UNSHARE_TAG, ACT.slice(0, 12));
    s.shares.push({ userId: "111122223333" });
    expect(await hand.call(ACT, c)).toMatchObject({ outcome: "ok" });
    expect(s.shares).toEqual([{ userId: "111122223333" }]);
  });

  it("the re-share adds back exactly what was removed, and its inverse is drawn from the forward's record", async () => {
    const { s, hand } = world([{ userId: ACCOUNT }]);
    s.tags.set(UNSHARE_TAG, ACT.slice(0, 12));
    const prior = { Shares: [], Removed: [{ userId: OUTSIDE }, { group: "all" }] } as unknown as Json;
    const fwd = call("unshare_snapshot", { Attribute: "createVolumePermission", Remove: "outside" }, prior);
    const inv = hand.inverse(ACT, fwd);
    expect(inv).toMatchObject({ op: "reshare_snapshot", recorded_prior: prior, params: {} });
    expect(await hand.call(ACT, inv as unknown as Obj)).toMatchObject({ outcome: "ok" });
    expect(s.shares).toEqual([{ userId: ACCOUNT }, { userId: OUTSIDE }, { group: "all" }]);
    expect(await hand.call(ACT, inv as unknown as Obj)).toEqual({ outcome: "already" });
    expect(hand.inverse(ACT, call("tag_snapshot", { Key: UNSHARE_TAG, Value: ACT12_MARK }))).toMatchObject({
      op: "untag_snapshot",
      params: { Key: UNSHARE_TAG },
    });
  });

  it("nothing outside is nothing to do, and an unreadable record refuses", async () => {
    const { s, hand } = world([{ userId: ACCOUNT }]);
    const none = call("unshare_snapshot", { Attribute: "createVolumePermission", Remove: "outside" }, {
      Shares: [{ userId: ACCOUNT }],
      Removed: [],
    } as unknown as Json);
    expect(await hand.call(ACT, none)).toEqual({ outcome: "already" });
    expect(await hand.dryRun(ACT, none)).toBe("already");
    const bad = call(
      "unshare_snapshot",
      { Attribute: "createVolumePermission", Remove: "outside" },
      { Removed: [{ group: "x" }] },
    );
    expect(await hand.call(ACT, bad)).toEqual({ outcome: "NoRecordedPrior" });
    expect(s.writes).toEqual([]);
  });

  it("refuses a resource that is not this kind's ARN", async () => {
    const { hand } = world([]);
    expect(
      await hand.call(ACT, {
        ...call("tag_snapshot", { Key: UNSHARE_TAG, Value: ACT12_MARK }),
        resource_arn: IMAGE_ARN,
      }),
    ).toEqual({ outcome: "BadResource" });
  });
});
