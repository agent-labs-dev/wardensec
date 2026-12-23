import { describe, expect, it } from "vitest";
import type { FoldState } from "../../authority/kernel/fold.js";
import { foldWith, GENESIS_SHA } from "../__fixtures__/fold.js";
import { type EffectiveParam, effectiveState } from "../effective.js";
import { EGRESS, PROXIED_REGIONS } from "./egress.js";
import { DERIVERS } from "./index.js";

// ProxiedRegions from scope.regions and the enabled regions; WorkloadEgressHosts from egress.hosts minus webhook
// hosts; WebhookHosts only while an effective channel uses one, kept separate from WorkloadEgressHosts on both hostings.

const NOW = Date.parse("2027-04-04T00:00:00Z");
const ENABLED = ["us-east-1", "eu-west-1", "ap-south-1"];
const only = (regions: string[]) => [{ key: "scope.regions", value: { mode: "only", regions }, by: "c".repeat(64) }];
const param = (params: readonly EffectiveParam[], name: string) => params.find((p) => p.name === name)?.value;

function carried(
  egress: string[],
  model: string | null,
  channels: { kind: "email" | "webhook" }[],
): Partial<FoldState> {
  return {
    genesis: {
      egress,
      model:
        model === null ? null : { planner_endpoint: { kind: "host", host: model, model_slug: "m" }, llm_enabled: true },
    },
    witness_records: { channels: channels.map((c, i) => ({ channel_id: `C-0000000${i}`, role: "alarm", ...c })) },
  } as unknown as Partial<FoldState>;
}

describe("ProxiedRegions", () => {
  it("is every enabled region under `all`, the home region always, sorted", () => {
    const eff = effectiveState(foldWith(), NOW, { home_region: "eu-west-1", enabled_regions: ENABLED }, DERIVERS);
    expect(param(eff.params, "ProxiedRegions")).toBe("ap-south-1,eu-west-1,us-east-1");
    expect(eff.params.find((p) => p.name === "ProxiedRegions")).toMatchObject({
      stack: "hub",
      rows: ["scope.regions"],
    });
  });

  it("is the chosen regions that are enabled, plus the home region, under `only`", () => {
    const eff = effectiveState(
      foldWith(only(["us-east-1", "me-central-1"])),
      NOW,
      { home_region: "eu-west-1", enabled_regions: ENABLED },
      [PROXIED_REGIONS],
    );
    expect(param(eff.params, "ProxiedRegions")).toBe("eu-west-1,us-east-1");
  });

  it("refuses the row's records when the gate could not read the enabled regions: no guessed list", () => {
    const eff = effectiveState(foldWith(), NOW, { home_region: "eu-west-1", enabled_regions: null }, [PROXIED_REGIONS]);
    expect(param(eff.params, "ProxiedRegions")).toBeUndefined();
    expect(eff.refused).toEqual([
      {
        rows: ["scope.regions"],
        code: "GATE_PARAM_NOT_READ",
        detail: "hub.ProxiedRegions: not read: the account's enabled regions",
      },
    ]);
  });
});

describe("the workload allow list and the webhook hosts", () => {
  const facts = { home_region: "eu-west-1", enabled_regions: ENABLED };

  it("unions only non-model webhook hosts and refuses a list beyond the hub limit", () => {
    const fold = foldWith(
      [],
      carried(["model.example.test", "z.example.test"], "model.example.test", [{ kind: "webhook" }]),
    );
    const derive = (webhook_hosts: string[]) => effectiveState(fold, NOW, { ...facts, webhook_hosts }, [EGRESS]);
    const eff = derive(["a.example.test", "z.example.test", "a.example.test", "model.example.test"]);
    expect(param(eff.params, "WebhookHosts")).toBe("a.example.test,z.example.test");
    expect(param(eff.params, "WorkloadEgressHosts")).toBe("");
    const hosts = Array.from({ length: 32 }, (_, i) => `h${i}.example.test`);
    expect(derive(hosts.slice(1)).refused).toEqual([]);
    expect(derive(hosts).refused).toMatchObject([{ code: "GATE_PARAM_UNSUPPORTED" }]);
    expect(param(derive(hosts).params, "WebhookHosts")).toBeUndefined();
  });

  it("keeps a carried model host off both routes and the webhook host on the push route", () => {
    const fold = foldWith(
      [],
      carried(["hooks.slack.com", "api.model.example"], "api.model.example", [{ kind: "webhook" }]),
    );
    const eff = effectiveState(fold, NOW, facts, [EGRESS]);
    expect(param(eff.params, "WorkloadEgressHosts")).toBe("");
    expect(param(eff.params, "WebhookHosts")).toBe("hooks.slack.com");
  });

  it("never puts a webhook host on the shared list, even with no channel using it yet", () => {
    const fold = foldWith([], carried(["hooks.slack.com", "events.example.org"], null, [{ kind: "email" }]));
    const eff = effectiveState(fold, NOW, facts, [EGRESS]);
    expect(param(eff.params, "WorkloadEgressHosts")).toBe("");
    expect(param(eff.params, "WebhookHosts")).toBe("");
  });

  it("is empty for both before genesis carries any host", () => {
    const eff = effectiveState(foldWith([], { genesis: null } as never), NOW, facts, [EGRESS]);
    expect(param(eff.params, "WorkloadEgressHosts")).toBe("");
    expect(param(eff.params, "WebhookHosts")).toBe("");
    expect(GENESIS_SHA).toHaveLength(64);
  });

  it("is registered with the gate, beside the regions", () => {
    expect(DERIVERS).toContain(EGRESS);
    expect(DERIVERS).toContain(PROXIED_REGIONS);
  });
});

describe("through the bell", () => {
  it("drives the hub to the derived values and journals the regions record, or refuses it without a read", async () => {
    const { MemoryGateStore } = await import("../__fixtures__/gate-store.js");
    const { reconcile } = await import("../reconcile.js");
    const { journalKey } = await import("../lease.js");
    const REC = "c".repeat(64);
    for (const read of [true, false]) {
      const store = new MemoryGateStore(() => NOW);
      const live: Record<string, string> = { ProxiedRegions: "", WorkloadEgressHosts: "", WebhookHosts: "" };
      const planned: Record<string, string>[] = [];
      await reconcile({
        store,
        now: () => NOW,
        fold: () => Promise.resolve(foldWith(only(["us-east-1"]))),
        homeRegion: "eu-west-1",
        ...(read ? { enabledRegions: () => Promise.resolve(ENABLED) } : {}),
        stacks: ["hub"],
        live: () => Promise.resolve(live),
        plan: (r) => {
          planned.push({ ...r.keeper_params });
          return Promise.resolve({ ok: true, plan: { plan_sha256: "e".repeat(64), refusals: [] } as never });
        },
        apply: (sha) => Promise.resolve({ ok: true, plan_sha256: sha, executed: true, change_set_arn: "arn" }),
        derivers: [PROXIED_REGIONS, EGRESS],
      });
      const j = store.json(journalKey(1)) as {
        records: { record_sha256: string; outcome: string; refusal?: string }[];
      };
      if (read) {
        expect(planned).toEqual([{ ProxiedRegions: "eu-west-1,us-east-1", WorkloadEgressHosts: "", WebhookHosts: "" }]);
        expect(j.records).not.toContainEqual({ record_sha256: REC, outcome: "applied" });
      } else {
        // The egress values already stand; with no list of regions nothing is planned and nothing claims applied.
        expect(planned).toEqual([]);
        expect(j.records.map((r) => r.record_sha256)).not.toContain(REC);
        expect(store.keys("gate/refusals/")).not.toContain(`gate/refusals/${REC}.json`);
      }
    }
  });
  it("a regions read that throws is journalled, answered and logged by the parameter it cost", async () => {
    const { MemoryGateStore } = await import("../__fixtures__/gate-store.js");
    const { reconcile } = await import("../reconcile.js");
    const { journalKey } = await import("../lease.js");
    const { reportReconcile } = await import("../handler.js");
    const store = new MemoryGateStore(() => NOW);
    const answer = await reconcile({
      store,
      now: () => NOW,
      fold: () => Promise.resolve(foldWith(only(["us-east-1"]))),
      homeRegion: "eu-west-1",
      enabledRegions: () => Promise.reject(new Error("connect timeout")),
      stacks: ["hub"],
      live: () => Promise.resolve({ ProxiedRegions: "", WorkloadEgressHosts: "", WebhookHosts: "" }),
      plan: () => Promise.reject(new Error("no plan expected")),
      apply: () => Promise.reject(new Error("no apply expected")),
      derivers: [PROXIED_REGIONS, EGRESS],
    });
    const said = { code: "GATE_PARAM_NOT_READ", detail: "hub.ProxiedRegions: not read: the account's enabled regions" };
    expect((store.json(journalKey(1)) as { refusals: unknown[] }).refusals).toContainEqual(said);
    expect(answer).toMatchObject({ ok: true, notices: [said] });
    const lines: { msg: string; fields: unknown }[] = [];
    reportReconcile(
      answer,
      { warn: (msg: string, fields: unknown) => lines.push({ msg, fields }) } as never,
      () => undefined,
    );
    expect(lines).toEqual([
      { msg: "install_gate.param_not_read", fields: { fn: "head", param: "hub.ProxiedRegions" } },
    ]);
  });
});
