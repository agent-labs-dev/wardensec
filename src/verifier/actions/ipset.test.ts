import { describe, expect, it } from "vitest";
import type { Json } from "../../authority/kernel/strictjson.js";
import { ACTION_WORDS, REFUSAL_WORDS } from "../../defend/words.js";
import { wafHand } from "../hands/wafv2.js";
import { buildPlan, type PlanInput } from "../judge/plan.js";
import { type DefendTarget, readTarget } from "../parse.js";
import { judgeCall } from "../trail-confirm.js";
import {
  type AddressGuardContext,
  addressGuard,
  blockSetAfter,
  blockSetFor,
  blockSetsOn,
  fenceOn,
  parseNet,
  RELEASE_AWS_RANGES,
  RELEASE_SHARED_EGRESS,
} from "./ipset.js";
import { actionOf, type DefendAction } from "./table.js";

// Block sets are opt-in; every block and every fence address passes the own, keeper, AWS and shared guards; an unpinned
// list refuses everything; the words say a block stops the web app, not AWS API calls; the hand adds exactly one
// address with the lock token and takes out only its own, unheld.

type Obj = { [k: string]: Json };
const ACCT = "444455556666";
const SET_ID = "0f0e0d0c-0b0a-4908-8706-050403020100";
const SET_V4 = `arn:aws:wafv2:eu-west-1:${ACCT}:regional/ipset/wardensec-block-v4/${SET_ID}`;
const SET_V6 = `arn:aws:wafv2:eu-west-1:${ACCT}:regional/ipset/wardensec-block-v6/${SET_ID}`;
const PINNED = { pinned: "1760918400", ipv4: ["3.5.140.0/22", "52.94.0.0/16"], ipv6: ["2600:1f00::/24"] };
const SHARED = { pinned: "2026-10-20", ipv4: ["185.220.100.0/22"], ipv6: [] };
const CTX: AddressGuardContext = {
  own: ["198.51.100.7/32", "198.51.100.8"],
  keepers: ["192.0.2.44/32"],
  aws: PINNED,
  shared: SHARED,
};
const A = actionOf("aws.wafv2.ipset.block") as DefendAction;

describe("the address guards", () => {
  it("refuse own, keeper, AWS and shared addresses, in that order, and pass anything else", () => {
    expect(addressGuard("198.51.100.7/32", CTX)).toBe("own_address");
    expect(addressGuard("198.51.100.8/32", CTX)).toBe("own_address");
    expect(addressGuard("192.0.2.44/32", CTX)).toBe("keeper_address");
    expect(addressGuard("52.94.12.1/32", CTX)).toBe("aws_address");
    expect(addressGuard("2600:1f00:1234::1/128", CTX)).toBe("aws_address");
    expect(addressGuard("185.220.101.4/32", CTX)).toBe("shared_address");
    expect(addressGuard("198.50.113.9/32", CTX)).toBeNull();
    expect(addressGuard("2606:4700::9/128", CTX)).toBeNull();
    expect(() => addressGuard("203.0.113.0/24", CTX)).toThrow(RangeError);
  });

  it("refuse every address while a list is not pinned: proof or silence", () => {
    expect(addressGuard("198.50.113.9/32", { ...CTX, aws: { pinned: null, ipv4: [], ipv6: [] } })).toBe("aws_address");
    expect(addressGuard("198.50.113.9/32", { ...CTX, shared: { pinned: null, ipv4: [], ipv6: [] } })).toBe(
      "shared_address",
    );
    // The release now ships both lists pinned (tools/check-ip-ranges.ts --release refuses one that is not), so the
    // default judges an address instead of refusing every one.
    expect(RELEASE_AWS_RANGES.pinned).not.toBeNull();
    expect(RELEASE_SHARED_EGRESS.pinned).not.toBeNull();
    expect(addressGuard("198.50.113.9/32", { own: [], keepers: [] })).toBeNull();
  });

  it("read CIDRs of both families by their bits", () => {
    expect(parseNet("10.1.2.3/8")).toEqual({ v6: false, base: 10n << 24n, bits: 8 });
    expect(parseNet("::1")?.bits).toBe(128);
    expect(parseNet("1.2.3.4/33")).toBeNull();
    expect(parseNet("1.2.3")).toBeNull();
  });
});

describe("the settings", () => {
  it("keep block sets off unless signed on, and the fence on unless signed off", () => {
    expect(blockSetsOn(undefined)).toBe(false);
    expect(blockSetsOn({})).toBe(false);
    expect(blockSetsOn({ block_sets: "true" })).toBe(false);
    expect(blockSetsOn({ block_sets: true })).toBe(true);
    expect(fenceOn({})).toBe(true);
    expect(fenceOn({ fence: false })).toBe(false);
  });
});

describe("the block row and its plan", () => {
  const target = (address: string, arn = SET_V4): DefendTarget =>
    readTarget({
      cloud: "aws",
      account: ACCT,
      region: "eu-west-1",
      type: "wafv2.ipset",
      arn,
      ipset_id: SET_ID,
      address,
    });
  const plan = (t: DefendTarget, addresses: PlanInput["addresses"], deny?: string[], action = A) =>
    buildPlan({
      install: "abcdefgh",
      plan_id: "01JA2B3C4D5E6F7G8H9J0K1M2N",
      request_sha256: "a".repeat(64),
      at: "2026-10-19T12:00:00Z",
      verifier_build: "b".repeat(64),
      intent: "apply",
      evidence_check: "c".repeat(64),
      census: 2,
      second_path: "mail",
      ...(addresses === undefined ? {} : { addresses }),
      items: [
        {
          action,
          target: t,
          time_box_s: action.boxes.default_s,
          observed: {
            identity: t.type === "wafv2.ipset" ? `${String(t.arn)}@${String(t.address)}` : String(t.unique_id),
            prior: {},
            blast: {},
            caveats: [],
            partial: false,
            ...(deny === undefined ? {} : { deny_sources: deny }),
          },
          cls: { cls: "standard", raises: [], raised_by_settings: false, class_inputs_sha256: "d".repeat(64) },
        },
      ],
    });

  it("adds one address to the set of its family, and the target refuses a mismatched family or a foreign set", () => {
    expect(A.apply.steps).toEqual(["block_address"]);
    expect(A.apply.inverse).toEqual(["unblock_address"]);
    expect(blockSetFor("198.50.113.9/32")).toBe("wardensec-block-v4");
    expect(blockSetFor("2606:4700::9/128")).toBe("wardensec-block-v6");
    expect(() => target("2606:4700::9/128")).toThrow();
    expect(() => target("198.50.113.9/32", SET_V6)).toThrow();
    expect(() => target("203.0.113.0/24")).toThrow();
    expect(() => target("198.50.113.9/32", SET_V4.replace("wardensec-block-v4", "partner-allow"))).toThrow();
    const out = plan(target("198.50.113.9/32"), { block_sets: true, guards: CTX });
    expect(out.ok).toBe(true);
    const fwd = ((((out as { plan: Obj }).plan.items as Obj[])[0] as Obj).binding as Obj).forward as Obj[];
    expect(fwd.map((s) => [s.op, s.resource_arn, s.params])).toEqual([
      ["block_address", SET_V4, { Address: "198.50.113.9/32" }],
    ]);
  });

  it("refuses while block sets are off, and refuses every guarded address", () => {
    expect(plan(target("198.50.113.9/32"), undefined)).toEqual({ ok: false, why: "class_disabled" });
    expect(plan(target("198.50.113.9/32"), { block_sets: false, guards: CTX })).toEqual({
      ok: false,
      why: "class_disabled",
    });
    for (const [addr, code] of [
      ["198.51.100.7/32", "own_address"],
      ["192.0.2.44/32", "keeper_address"],
      ["52.94.12.1/32", "aws_address"],
      ["185.220.101.4/32", "shared_address"],
    ] as const) {
      expect(plan(target(addr), { block_sets: true, guards: CTX })).toEqual({ ok: false, why: code });
    }
  });

  it("binds a session cutoff only to the installation policy, irrespective of old address observations", () => {
    const fence = actionOf("aws.iam.role.fence") as DefendAction;
    const role = readTarget({
      cloud: "aws",
      account: ACCT,
      region: "global",
      type: "iam.role",
      arn: `arn:aws:iam::${ACCT}:role/app`,
      unique_id: "AROAEXAMPLEEXAMPLE01",
    });
    const fixed = plan(role, undefined, [], fence);
    expect(fixed.ok).toBe(true);
    expect(JSON.stringify(fixed)).toContain(`arn:aws:iam::${ACCT}:policy/wardensec/Wardensec-Defend-Fence-abcdefgh`);
    expect(plan(role, undefined, ["198.50.113.9/32"], fence)).toEqual(fixed);
    expect(plan(role, { block_sets: false, guards: CTX }, ["198.50.113.9/32", "52.94.12.1/32"], fence)).toEqual(fixed);
  });

  it("says what a block does and does not stop, and words every guard", () => {
    expect(ACTION_WORDS["aws.wafv2.ipset.block"].does).toMatch(/does not stop AWS API calls/);
    for (const c of ["own_address", "aws_address", "keeper_address", "shared_address", "non_public_address"] as const) {
      expect(REFUSAL_WORDS[c].length).toBeGreaterThan(10);
    }
  });
});

describe("the block hand", () => {
  function world(start: string[], held = false) {
    let list = [...start];
    let lock = 0;
    const writes: string[][] = [];
    const hand = wafHand({
      reader: () => ({
        getIPSet: () =>
          Promise.resolve({
            addresses: [...list],
            description: "d",
            lockToken: `0000000${lock}-0000-4000-8000-000000000000`,
          }),
      }),
      writer: () => ({
        updateIPSet: (_s, _n, _i, addresses, description, token) => {
          if (description !== "d" || token !== `0000000${lock}-0000-4000-8000-000000000000`) throw new Error("stale");
          list = [...addresses];
          lock++;
          writes.push([...addresses]);
          return Promise.resolve({});
        },
      }),
      heldByOthers: () => Promise.resolve(held),
      now: () => 0,
      sleep: () => Promise.resolve(),
    });
    return { hand, writes, list: () => list };
  }
  const call = (op: string, prior?: string[], Address = "203.0.113.9/32"): Obj => ({
    item: 0,
    step: 0,
    op,
    account: ACCT,
    region: "eu-west-1",
    resource_arn: SET_V4,
    params: { Address },
    ...(prior === undefined ? {} : { recorded_prior: { Addresses: prior } }),
  });

  it("compares expanded IPv6 responses on apply, read-back and undo while retaining network prefix lengths", async () => {
    const host = "2001:db8::9/128";
    const expanded = "2001:0DB8:0000:0000:0000:0000:0000:0009/128";
    const network = "2001:0db8:0001:0000:0000:0000:0000:0000/64";
    const w = world([network]);
    const block = { ...call("block_address", ["2001:db8:1::/64"], host), resource_arn: SET_V6 };
    expect(await w.hand.call("h", block)).toEqual({ outcome: "ok" });
    w.list().splice(0, 2, network, expanded);
    expect(await w.hand.observe("h", block)).toBe("effect");
    expect(await w.hand.readBack("h", [block])).toBe(true);
    expect(await w.hand.call("h", block)).toEqual({ outcome: "already" });
    const undo = w.hand.inverse("h", block);
    const recorded_prior = await w.hand.prior("h", undo);
    if (!recorded_prior) throw Error("missing unblock prior");
    expect(await w.hand.call("h", { ...undo, recorded_prior })).toEqual({ outcome: "ok" });
    expect(w.list()).toEqual(["2001:db8:1::/64"]);
    expect(await w.hand.observe("h", block)).toBe("none");
    expect(await w.hand.call("h", { ...block, params: { Address: expanded } })).toEqual({ outcome: "BadParams" });
  });

  it("adds exactly its address with the lock token, keeps the description, and reads back", async () => {
    const w = world(["198.51.100.99/32"]);
    const prior = (await w.hand.prior("h", call("block_address") as never)) as Obj;
    expect(prior).toEqual({ Addresses: ["198.51.100.99/32"] });
    expect(await w.hand.call("h", call("block_address", ["198.51.100.99/32"]))).toEqual({ outcome: "ok" });
    expect(w.writes).toEqual([["198.51.100.99/32", "203.0.113.9/32"]]);
    expect(await w.hand.call("h", call("block_address", ["198.51.100.99/32"]))).toEqual({ outcome: "already" });
    expect(await w.hand.readBack("h", [call("block_address")])).toBe(true);
    expect(blockSetAfter(["b", "a"], "c", true)).toEqual(["a", "b", "c"]);
  });

  it("refuses a set changed since its intent, and a mismatched address, without writing", async () => {
    const w = world(["198.51.100.99/32", "198.51.100.100/32"]);
    expect(await w.hand.call("h", call("block_address", ["198.51.100.99/32"]))).toEqual({ outcome: "IPSetChanged" });
    expect(await w.hand.call("h", call("block_address", [], "2001:db8::9/128"))).toEqual({ outcome: "BadParams" });
    expect(w.writes).toEqual([]);
  });

  // The inverse records the list it reads, like the forward, so its one write is held to that list.
  it("takes out only its own address, and none another live act holds", async () => {
    const w = world(["198.51.100.99/32", "203.0.113.9/32"]);
    const draft = w.hand.inverse("h", call("block_address"));
    const recorded = await w.hand.prior("h", draft);
    expect(recorded).toEqual({ Addresses: ["198.51.100.99/32", "203.0.113.9/32"] });
    const inv = { ...draft, recorded_prior: recorded };
    expect(await w.hand.call("h", inv as unknown as Obj)).toEqual({ outcome: "ok" });
    expect(w.list()).toEqual(["198.51.100.99/32"]);
    expect(await w.hand.call("h", inv as unknown as Obj)).toEqual({ outcome: "already" });
    const held = world(["203.0.113.9/32"], true);
    expect(await held.hand.call("h", inv as unknown as Obj)).toEqual({ outcome: "already" });
    expect(held.writes).toEqual([]);
  });

  it("refuses an unblock without a recorded list, or on a set changed since its intent, without writing", async () => {
    const w = world(["198.51.100.99/32", "203.0.113.9/32", "198.51.100.100/32"]);
    expect(await w.hand.call("h", call("unblock_address"))).toEqual({ outcome: "NoRecordedPrior" });
    expect(await w.hand.call("h", call("unblock_address", ["198.51.100.99/32", "203.0.113.9/32"]))).toEqual({
      outcome: "IPSetChanged",
    });
    expect(w.writes).toEqual([]);
  });

  it("confirms an unblock in CloudTrail only by exactly the recorded list less its address", () => {
    const act_hash = "1c154ab822a1".padEnd(64, "0");
    const identity = `wd-defend-${act_hash.slice(0, 32)}`;
    const recorded = ["198.51.100.99/32", "203.0.113.9/32"];
    const verdict = (addresses: string[]) => {
      const intent = call("unblock_address", recorded);
      const applied = {
        ...intent,
        outcome: "ok",
        session: { access_key_id: "ASIAKEY0000000000002", mode: "revert" },
      };
      const event = {
        eventName: "UpdateIPSet",
        eventSource: "wafv2.amazonaws.com",
        readOnly: "false",
        accessKeyId: "ASIAKEY0000000000002",
        cloudTrailEvent: JSON.stringify({
          userIdentity: { sessionContext: { sourceIdentity: identity } },
          requestParameters: { name: "wardensec-block-v4", scope: "REGIONAL", id: SET_ID, addresses, lockToken: "x" },
        }),
      };
      return judgeCall({ act_hash, kind: "applied", call: applied as Obj, intent }, [event]);
    };
    expect(verdict(["198.51.100.99/32"])).toBe("confirmed");
    // Wiping the set, or swapping in the estate's own egress, lacks the address too but is no unblock.
    expect(verdict([])).toBe("deviation");
    expect(verdict(["198.51.100.1/32"])).toBe("deviation");
    expect(verdict(["198.51.100.99/32", "198.51.100.1/32"])).toBe("deviation");
  });

  it("is confirmed in CloudTrail only by exactly the recorded list plus its address", () => {
    const act_hash = "1c154ab822a1".padEnd(64, "0");
    const identity = `wd-defend-${act_hash.slice(0, 32)}`;
    const c = (addresses: string[]) => ({
      act_hash,
      kind: "applied" as const,
      call: {
        ...call("block_address", ["198.51.100.99/32"]),
        outcome: "ok",
        session: { access_key_id: "ASIAKEY0000000000001", mode: "act" },
      },
      intent: call("block_address", ["198.51.100.99/32"]),
      events: [
        {
          eventName: "UpdateIPSet",
          eventSource: "wafv2.amazonaws.com",
          readOnly: "false",
          accessKeyId: "ASIAKEY0000000000001",
          cloudTrailEvent: JSON.stringify({
            userIdentity: { sessionContext: { sourceIdentity: identity } },
            requestParameters: {
              name: "wardensec-block-v4",
              scope: "REGIONAL",
              id: SET_ID,
              addresses,
              lockToken: "x",
            },
          }),
        },
      ],
    });
    const verdict = (addresses: string[]) => {
      const x = c(addresses);
      return judgeCall({ act_hash: x.act_hash, kind: x.kind, call: x.call as Obj, intent: x.intent }, x.events);
    };
    expect(verdict(["198.51.100.99/32", "203.0.113.9/32"])).toBe("confirmed");
    expect(verdict(["203.0.113.9/32"])).toBe("deviation");
    expect(verdict(["198.51.100.99/32", "203.0.113.9/32", "0.0.0.0/1"])).toBe("deviation");
  });
});

it.each([
  "0.1.2.3",
  "10.255.255.255",
  "100.64.0.0",
  "100.127.255.255",
  "127.0.0.1",
  "169.254.169.254",
  "172.16.0.0",
  "172.31.255.255",
  "192.168.1.1",
  "192.0.0.1",
  "192.0.2.7",
  "198.18.0.4",
  "198.19.255.255",
  "198.51.100.1",
  "203.0.113.7",
  "224.1.2.3",
  "239.255.255.255",
  "240.0.0.1",
  "255.255.255.255",
  "::",
  "::1",
  "::ffff:a00:1",
  "64:ff9b::1",
  "100::1",
  "2001::1",
  "2001:db8::1",
  "2002:a01:1::1",
  "2606:4700::5efe:a00:1",
  "3fff::1",
  "fc00::1",
  "fdff::1",
  "fe80::1",
  "febf::1",
  "ff02::1",
])("refuses non-public host %s even with empty signed address lists", (address) => {
  const host = address + (address.includes(":") ? "/128" : "/32");
  expect(addressGuard(host, { ...CTX, own: [], keepers: [] })).toBe("non_public_address");
});
