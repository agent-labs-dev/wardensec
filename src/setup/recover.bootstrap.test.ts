import { describe, expect, it } from "vitest";
import { loadTemplate, TEMPLATES } from "../../tools/policy-docs.js";
import { startingValues } from "../gate/__fixtures__/head-world.js";
import { FACT_PARAMETERS, GATE_STACK_NAMES, type GateStack } from "../gate/api.js";
import { STACK_NAMES } from "../install/contract.js";
import { BootstrapEstate } from "../testing/__fixtures__/fake-estate.js";
import type { Act } from "./act.js";
import { applyThroughGate } from "./execute.js";
import { headGateClient, transportFor } from "./gate-client.js";

// A failed initial Hub create can leave retained resources. Gate leaves those resources for the
// account administrator's stopped-install removal regardless of the former bootstrap window.

const HOUR = 3_600_000;
const CREATED = new Date("2026-11-01T10:00:00Z").getTime();
const ACCOUNT = "111122223333";
const INSTALL = "abcd2345";
const DEPLOY = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`;
const HUB_ID = `arn:aws:cloudformation:eu-west-1:${ACCOUNT}:stack/wardensec-hub/5d1e2f30-0000-4000-8000-0000000000f3`;
const KEY = "ba775042-1111-4222-8333-444455556666";
const bucket = (kind: string) => `wardensec-${kind}-${ACCOUNT}-${INSTALL}`;
const KEPT_BUCKETS: Record<string, string> = {
  StateBucket: bucket("state"),
  SignedCodeBucket: bucket("signed"),
  SpoolBucket: bucket("spool"),
  AdvisoriesBucket: bucket("advisories"),
};

const hubTemplate = loadTemplate(TEMPLATES.find((t) => t.name === "hub") as (typeof TEMPLATES)[number]) as unknown as {
  Resources: Record<string, { Type: string; DeletionPolicy?: string }>;
};

/** The hub stack as Run 16 left it: every resource of the real template, the kept ones DELETE_SKIPPED. */
function rolledBack(e: BootstrapEstate, over: { tags?: Record<string, string> } = {}): void {
  const w = e.world;
  const resources = Object.entries(hubTemplate.Resources).map(([id, r]) => {
    if (id in KEPT_BUCKETS) return { id, type: r.Type, physical: KEPT_BUCKETS[id], status: "DELETE_SKIPPED" };
    if (id === "LedgerKey") return { id, type: r.Type, physical: KEY, status: "DELETE_SKIPPED" };
    return { id, type: r.Type, status: "DELETE_COMPLETE" };
  });
  w.stacks.set(STACK_NAMES.hub, {
    id: HUB_ID,
    status: "ROLLBACK_COMPLETE",
    params: startingValues("hub"),
    outputs: {},
    created: "2026-11-01T14:20:00Z",
    region: "eu-west-1",
    role: DEPLOY,
    changeSetId: `arn:aws:cloudformation:eu-west-1:${ACCOUNT}:changeSet/wd-gate-0123456789abcdef-${"a".repeat(32)}/00000000-0000-4000-8000-000000000001`,
    tags: over.tags ?? { "wardensec:install": INSTALL, "wardensec:release": e.releaseSha256 },
    resources,
  });
  for (const [id, name] of Object.entries(KEPT_BUCKETS)) {
    w.keptBuckets.set(name, {
      tags: {
        "aws:cloudformation:stack-id": HUB_ID,
        "aws:cloudformation:logical-id": id,
        "wardensec:install": INSTALL,
      },
      versions: 0,
    });
  }
  w.keptKeys.set(KEY, {
    state: "Enabled",
    created: "2026-11-01T14:21:30Z",
    tags: { "wardensec:install": INSTALL },
    grants: 0,
  });
}

function hubValues(): Record<string, string> {
  const all = { ...startingValues("hub"), GlobalRegion: "us-east-1" };
  return Object.fromEntries(Object.entries(all).filter(([k]) => !FACT_PARAMETERS.includes(k)));
}

const actOf = (id: string, stack: GateStack) => ({ id, stack: { name: GATE_STACK_NAMES[stack] } }) as unknown as Act;

async function a06(
  e: BootstrapEstate,
  at: () => number,
  recoverStackId?: string | null,
  sleep?: (ms: number) => Promise<void>,
) {
  const t = transportFor("pre_genesis", { aws: e.aws, gate: headGateClient(e.invokeAt(at, sleep)) });
  if (t.kind !== "gate") throw new Error("not the bootstrap transport");
  const lines: string[] = [];
  const out = await applyThroughGate(
    t.client,
    {
      act: actOf("A06", "hub"),
      releaseSha256: e.releaseSha256,
      keeperParams: hubValues(),
      ...(recoverStackId === null
        ? {}
        : {
            disclosed: {
              existingResources: new Set<string>(),
              ...(recoverStackId === undefined ? {} : { recoverStackId }),
            },
          }),
    },
    { out: (l) => lines.push(l), approve: async () => true },
  );
  return { out, lines };
}

const at = () => CREATED + 2 * HOUR;
const untouched = (e: BootstrapEstate) => {
  expect(e.world.stacks.get(STACK_NAMES.hub)?.status).toBe("ROLLBACK_COMPLETE");
  expect([...e.world.keptBuckets.keys()].sort()).toEqual(Object.values(KEPT_BUCKETS).sort());
  expect(e.world.keptKeys.get(KEY)?.state).toBe("Enabled");
  expect(e.world.deletedStacks).toEqual([]);
};

describe("a first create that rolled back, before genesis", () => {
  it("is the real retained set: the hub template keeps exactly these, with DeletionPolicy Retain", () => {
    const retained = Object.entries(hubTemplate.Resources)
      .filter(([, r]) => r.DeletionPolicy === "Retain" || r.DeletionPolicy === "RetainExceptOnCreate")
      .map(([id]) => id);
    for (const id of Object.keys(KEPT_BUCKETS)) expect(retained).toContain(id);
    expect(retained).not.toContain("LedgerKey");
  });

  it.each(["during the original window", "after the window", "for a different stack ARN"] as const)(
    "denies Gate repair %s and preserves the failed Hub and everything AWS kept",
    async (phase) => {
      const e = new BootstrapEstate(CREATED);
      rolledBack(e);
      const clock = phase === "after the window" ? () => CREATED + 24 * HOUR : at;
      const target = phase === "for a different stack ARN" ? HUB_ID.replace(/f3$/, "f4") : HUB_ID;
      const { out, lines } = await a06(e, clock, target);
      expect(out, lines.join("\n")).toMatchObject({ state: "refused" });
      untouched(e);
      expect(e.world.executed).toEqual([]);
      expect([...e.world.changeSets.values()].filter((change) => change.stack === STACK_NAMES.hub)).toEqual([]);
    },
  );
});
