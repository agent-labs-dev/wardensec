import { describe, expect, it } from "vitest";
import type { FoldState } from "../../authority/kernel/fold.js";
import { CHANNEL_DOMAIN, channelFingerprint } from "../../authority/kernel/genesis.js";
import { LANES } from "../../authority/kernel/policykeys/model-target.js";
import { STACK_NAMES } from "../../install/contract.js";
import { ALERT_SLOTS, NOTICE_SLOTS } from "../../install/subscription-slots.js";
import { modelLaneParam, SIGNED_MODEL_FIELDS } from "../../model/scanner-route.js";
import { foldWith } from "../__fixtures__/fold.js";
import { MemoryGateStore } from "../__fixtures__/gate-store.js";
import { GATE_STACK_NAMES } from "../api.js";
import { effectiveState, type GateFacts } from "../effective.js";
import { reconcile } from "../reconcile.js";
import { DERIVERS, GATE_DRIFT_PARAMS } from "./index.js";
import { SUBSCRIPTIONS } from "./subscriptions.js";

// The hub's alarm and notice topic subscriptions from the effective witness.channels e-mail entries, each address
// proved against its channel's fingerprint; OwnerEmail stays the launcher's and nothing derived removes it; no
// reconcile ever plans a Witness stack.

const NOW = Date.parse("2027-04-04T00:00:00Z");
const NONCE = "0123456789abcdef0123456789abcdef";
type Ch = { id: string; role: "alarm" | "notice" | "report"; kind?: "email" | "webhook"; address: string };
function setup(chs: Ch[], openings: Ch[] = chs) {
  const fold = foldWith([], {
    witness_records: {
      channels: chs.map((c) => ({
        channel_id: c.id,
        role: c.role,
        kind: c.kind ?? "email",
        fp: channelFingerprint(c.id, NONCE, c.address.toLowerCase()),
        format: null,
        events: null,
        keeper_id: null,
      })),
    },
  } as unknown as Partial<FoldState>);
  const facts: GateFacts = {
    channel_openings: new Map(openings.map((c) => [c.id, { address: c.address, nonce: NONCE }])),
    fixed_addresses: { alert: [], notice: ["owner@example.com"] },
  };
  return { fold, facts };
}
const params = (chs: Ch[], openings?: Ch[], extra: Partial<GateFacts> = {}) => {
  const { fold, facts } = setup(chs, openings);
  return effectiveState(fold, NOW, { ...facts, ...extra }, [SUBSCRIPTIONS]);
};
const value = (eff: ReturnType<typeof params>, name: string) => eff.params.find((p) => p.name === name)?.value;

describe("the hub topic subscriptions", () => {
  it("subscribe alarm channels to the alarm topic and notice channels to the notice topic, sorted, reports to neither", () => {
    const eff = params([
      { id: "C-00000001", role: "alarm", address: "ops@example.com" },
      { id: "C-00000002", role: "notice", address: "b@example.com" },
      { id: "C-00000003", role: "notice", address: "a@example.com" },
      { id: "C-00000004", role: "report", address: "reports@example.com" },
      { id: "C-00000005", role: "alarm", kind: "webhook", address: "hooks.example" },
    ]);
    expect(value(eff, "AlertTopicSubscriptions")).toBe("ops@example.com");
    expect(value(eff, "NoticeTopicSubscriptions")).toBe("a@example.com,b@example.com");
    expect(eff.params.every((p) => p.stack === "hub")).toBe(true);
    expect(CHANNEL_DOMAIN).toContain("channel");
  });

  it("never derives the owner address, so no derived change can remove its subscription", () => {
    const eff = params([
      { id: "C-00000001", role: "alarm", address: "ops@example.com" },
      { id: "C-00000002", role: "notice", address: "Owner@Example.com" },
    ]);
    expect(value(eff, "NoticeTopicSubscriptions")).toBe("");
    expect(eff.params.map((p) => p.name)).not.toContain("OwnerEmail");
  });

  it("derives nothing when an address cannot be proved against its channel: never a list missing a channel", () => {
    const chs: Ch[] = [
      { id: "C-00000001", role: "alarm", address: "ops@example.com" },
      { id: "C-00000002", role: "notice", address: "b@example.com" },
    ];
    for (const openings of [[chs[0] as Ch], [chs[0] as Ch, { ...(chs[1] as Ch), address: "swapped@example.com" }]]) {
      const eff = params(chs, openings);
      expect(eff.params).toEqual([]);
      expect(eff.refused).toEqual([
        {
          rows: ["witness.channels"],
          code: openings.length === 1 ? "GATE_EXECUTE_PENDING" : "GATE_PARAM_NOT_READ",
          detail:
            openings.length === 1
              ? "Waiting for the signed opening for channel C-00000002."
              : "The recipient change was not made because the opening for C-00000002 did not prove its address. Sign again.",
        },
      ]);
    }
  });

  it("refuses more addresses than the hub has subscriptions for", () => {
    const many = Array.from({ length: NOTICE_SLOTS + 1 }, (_, i) => ({
      id: `C-1000000${i.toString(16)}`,
      role: "notice" as const,
      address: `n${i}@example.com`,
    }));
    expect(params(many).refused[0]?.code).toBe("GATE_TEMPLATE_SHAPE");
    expect(ALERT_SLOTS).toBeGreaterThan(0);
  });
});

// A slot is a CloudFormation resource whose Endpoint is a replacement property. Moving an address to another slot
// creates the new slot's subscription and then deletes the old slot's physical id, which SNS hands back for an
// already-confirmed endpoint: the address would stop getting alarms while every check reads it as subscribed. Slots are
// therefore stable: an address keeps the slot the live hub gives it, and only new addresses take free slots.
describe("the subscription slots are stable", () => {
  const alarm = (id: string, address: string): Ch => ({ id, role: "alarm", address });
  const notice = (id: string, address: string): Ch => ({ id, role: "notice", address });
  const slots = (v: string | undefined) => (v ?? "").split(",");

  it("adding an address before another in sort order leaves the other in its slot", () => {
    const eff = params([alarm("C-00000001", "a@x.example"), alarm("C-00000002", "b@x.example")], undefined, {
      hub_live: { AlertTopicSubscriptions: "b@x.example" },
    });
    expect(value(eff, "AlertTopicSubscriptions")).toBe("b@x.example,a@x.example");
  });

  it("removing an address empties its slot and moves no other address", () => {
    const live = { NoticeTopicSubscriptions: "a@x.example,b@x.example,c@x.example" };
    const eff = params([notice("C-00000001", "a@x.example"), notice("C-00000003", "c@x.example")], undefined, {
      hub_live: live,
    });
    expect(slots(value(eff, "NoticeTopicSubscriptions"))).toEqual(["a@x.example", "", "c@x.example"]);
  });

  it("puts a new address in the first free slot, and keeps every other address where the live hub holds it", () => {
    const before = ["d@x.example", "", "b@x.example", "a@x.example"];
    const eff = params(
      [
        alarm("C-00000001", "a@x.example"),
        alarm("C-00000002", "b@x.example"),
        alarm("C-00000004", "d@x.example"),
        alarm("C-00000005", "c@x.example"),
      ],
      undefined,
      { hub_live: { AlertTopicSubscriptions: before.join(",") } },
    );
    const after = slots(value(eff, "AlertTopicSubscriptions"));
    expect(after).toEqual(["d@x.example", "c@x.example", "b@x.example", "a@x.example"]);
    for (const [i, a] of before.entries()) if (a !== "") expect(after[i], a).toBe(a);
  });

  it("every insertion or removal leaves every other address's slot unchanged", () => {
    const pool = ["a@x.example", "b@x.example", "c@x.example", "d@x.example"];
    for (let mask = 0; mask < 16; mask++) {
      const start = pool.filter((_, i) => mask & (1 << i));
      const first = params(
        start.map((a, i) => alarm(`C-0000000${i + 1}`, a)),
        undefined,
        { hub_live: {} },
      );
      const live = value(first, "AlertTopicSubscriptions") ?? "";
      for (const flip of pool) {
        const next = start.includes(flip) ? start.filter((a) => a !== flip) : [...start, flip];
        const eff = params(
          next.map((a, i) => alarm(`C-0000000${i + 1}`, a)),
          undefined,
          { hub_live: { AlertTopicSubscriptions: live } },
        );
        const was = slots(live);
        const now = slots(value(eff, "AlertTopicSubscriptions"));
        for (const [i, a] of was.entries()) {
          if (a !== "" && a !== flip) expect(now[i], `${live} -> ${next.join(",")}: ${a}`).toBe(a);
        }
        expect(new Set(now.filter((a) => a !== "")), live).toEqual(new Set(next));
      }
    }
  });

  it("derives nothing while the live hub could not be read, so no slot is assigned blind", () => {
    const eff = params([alarm("C-00000001", "a@x.example")], undefined, { hub_live: null });
    expect(eff.params).toEqual([]);
    expect(eff.refused[0]?.code).toBe("GATE_PARAM_NOT_READ");
  });

  it("keeps the gate's Pager address out of the hub slots, and derives nothing while it could not be read", () => {
    const chs = [alarm("C-00000001", "pager@x.example"), alarm("C-00000002", "b@x.example")];
    const read = params(chs, undefined, { hub_live: {}, fixed_addresses: { alert: ["Pager@x.example"], notice: [] } });
    expect(value(read, "AlertTopicSubscriptions")).toBe("b@x.example");
    const unread = params(chs, undefined, { hub_live: {}, fixed_addresses: null });
    expect(unread.params).toEqual([]);
    expect(unread.refused[0]).toMatchObject({ code: "GATE_PARAM_NOT_READ", detail: expect.stringContaining("Pager") });
  });
});

describe("no reconcile plan names a Witness stack", () => {
  // widened this test's subject: the member targets are organisation-stack parameters (2.4: "The bell writes only hub,
  // org, member, edge and chart parameters"); still never a Witness stack.
  it("the gate knows no Witness stack, every deriver derives hub or org parameters only, and the bell drives what it knows", async () => {
    expect(Object.values(STACK_NAMES).some((n) => /witness/i.test(n))).toBe(false);
    const { fold, facts } = setup([
      { id: "C-00000001", role: "alarm", address: "ops@example.com" },
      { id: "C-00000002", role: "notice", address: "b@example.com" },
    ]);
    const eff = effectiveState(
      fold,
      NOW,
      { ...facts, home_region: "eu-west-1", enabled_regions: ["eu-west-1"] },
      DERIVERS,
    );
    for (const p of eff.params) expect(["hub", "org"], p.name).toContain(p.stack);
    // The closed label set drift is counted under is exactly what the derivers set. The agents' two model lists derive
    // only once a record set the model choice, which this fold has not; agents.test.ts holds those labels against a fold
    // that has. The gate stack's GenesisHash derives only from a fold that read position 0's hash, which this one did not;
    // derived/index.test.ts holds that label. The hub's DefendEnabled derives only once Defend has been on and
    // its stack exists, which this fold has not; head-wiring.test.ts holds it. The hub's A17Readback derives only once the
    // fold holds the readback; readback.test.ts holds it.
    const later = [
      "hub.AgentModelArns",
      "hub.AgentRoutedModelArns",
      ...LANES.flatMap((lane) => SIGNED_MODEL_FIELDS.map((field) => `hub.${modelLaneParam(lane, field)}`)),
      "gate.GenesisHash",
      "hub.DefendEnabled",
      "hub.A17Readback",
      "hubGlobal.ReconHubRegion",
    ];
    expect(eff.params.map((p) => `${p.stack}.${p.name}`).sort()).toEqual(
      GATE_DRIFT_PARAMS.filter((p) => !later.includes(p)).sort(),
    );
    const planned: string[] = [];
    const store = new MemoryGateStore(() => NOW);
    await reconcile({
      store,
      now: () => NOW,
      fold: () => Promise.resolve(fold),
      homeRegion: "eu-west-1",
      stacks: Object.keys(STACK_NAMES) as (keyof typeof STACK_NAMES)[],
      live: () => Promise.resolve({ OwnerEmail: "owner@example.com" }),
      channelOpening: (id) =>
        Promise.resolve(
          ({ "C-00000001": "ops@example.com", "C-00000002": "b@example.com" } as Record<string, string>)[id] ===
            undefined
            ? null
            : { address: id === "C-00000001" ? "ops@example.com" : "b@example.com", nonce: NONCE },
        ),
      plan: (r) => {
        planned.push(GATE_STACK_NAMES[r.stack]);
        return Promise.resolve({ ok: true, plan: { plan_sha256: "e".repeat(64), refusals: [] } as never });
      },
      apply: (sha) => Promise.resolve({ ok: true, plan_sha256: sha, executed: true, change_set_arn: "arn" }),
    });
    expect(planned).toEqual(["wardensec-hub", "wardensec-org"]);
  });
});
