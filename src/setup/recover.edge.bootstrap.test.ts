import { describe, expect, it } from "vitest";
import { loadTemplate, TEMPLATES } from "../../tools/policy-docs.js";
import { GATE_STACK_NAMES, type GateStack } from "../gate/api.js";
import { STACK_NAMES } from "../install/contract.js";
import { BootstrapEstate } from "../testing/__fixtures__/fake-estate.js";
import type { Act } from "./act.js";
import { applyThroughGate } from "./execute.js";
import { headGateClient, transportFor } from "./gate-client.js";

// The failed Edge create can retain its Cognito pool and log bucket. The account administrator owns cleanup.

const HOUR = 3_600_000;
const CREATED = new Date("2026-11-01T10:00:00Z").getTime();
const ACCOUNT = "111122223333";
const INSTALL = "abcd2345";
const DEPLOY = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`;
const EDGE_ID = `arn:aws:cloudformation:eu-west-1:${ACCOUNT}:stack/wardensec-edge/5d1e2f30-0000-4000-8000-0000000000e5`;
const POOL = "eu-west-1_RetainedP1";
const OPERATION = "wardensec-0123456789abcdef";
const LOGS = `wardensec-edge-logs-${ACCOUNT}-${INSTALL}`;

const edgeTemplate = loadTemplate(
  TEMPLATES.find((t) => t.name === "edge") as (typeof TEMPLATES)[number],
) as unknown as {
  Resources: Record<string, { Type: string; DeletionPolicy?: string; UpdateReplacePolicy?: string }>;
};

/** The edge stack as the first A10 left it, once its rollback finished: every resource gone but the retained ones. */
function rolledBack(
  e: BootstrapEstate,
  over: {
    legacyPool?: boolean;
    pool?: Partial<NonNullable<ReturnType<typeof e.world.keptPools.get>>> | null;
    logs?: boolean | { tags: Record<string, string> | null; versions?: number };
  } = {},
): void {
  const w = e.world;
  const kept: Record<string, string> = {
    ...(over.legacyPool ? { UserPool: POOL } : {}),
    ...(over.logs !== undefined && over.logs !== false ? { EdgeLogBucket: LOGS } : {}),
  };
  const resources = Object.entries(edgeTemplate.Resources).map(([id, r]) =>
    id in kept
      ? { id, type: r.Type, physical: kept[id], status: "DELETE_SKIPPED" }
      : { id, type: r.Type, status: "DELETE_COMPLETE" },
  );
  if (over.legacyPool)
    resources.push({ id: "UserPool", type: "AWS::Cognito::UserPool", physical: POOL, status: "DELETE_SKIPPED" });
  w.stacks.set(STACK_NAMES.edge, {
    id: EDGE_ID,
    status: "ROLLBACK_COMPLETE",
    params: {},
    outputs: {},
    created: "2026-11-01T14:20:00Z",
    region: "eu-west-1",
    role: DEPLOY,
    tags: { "wardensec:install": INSTALL, "wardensec:release": e.releaseSha256 },
    events: [
      { status: "ROLLBACK_COMPLETE" },
      { status: "ROLLBACK_IN_PROGRESS", reason: "The following resource(s) failed to create: [WebAcl]." },
      { status: "CREATE_IN_PROGRESS", reason: "User Initiated", token: OPERATION },
      { status: "REVIEW_IN_PROGRESS", reason: "User Initiated" },
    ],
    resources,
  });
  if (over.pool !== null)
    w.keptPools.set(POOL, {
      tags: {
        "wardensec:install": INSTALL,
        "aws:cloudformation:stack-id": EDGE_ID,
        "aws:cloudformation:logical-id": "UserPool",
      },
      protection: "ACTIVE",
      users: [{ name: "wd-owner", status: "FORCE_CHANGE_PASSWORD" }],
      created: Date.parse("2026-11-01T14:21:00Z"),
      ...over.pool,
    });
  if (over.logs === true)
    w.keptBuckets.set(LOGS, {
      tags: { "aws:cloudformation:stack-id": EDGE_ID, "wardensec:install": INSTALL },
      versions: 0,
    });
  else if (over.logs !== undefined && over.logs !== false)
    w.keptBuckets.set(LOGS, { tags: over.logs.tags, versions: over.logs.versions ?? 0 });
}

const actOf = (id: string, stack: GateStack) => ({ id, stack: { name: GATE_STACK_NAMES[stack] } }) as unknown as Act;
const at = () => CREATED + 2 * HOUR;

async function a10(
  e: BootstrapEstate,
  recoverStackId: string | null = EDGE_ID,
  clock: { at: () => number; sleep?: (ms: number) => Promise<void> } = { at },
) {
  const t = transportFor("pre_genesis", { aws: e.aws, gate: headGateClient(e.invokeAt(clock.at, clock.sleep)) });
  if (t.kind !== "gate") throw new Error("not the bootstrap transport");
  const lines: string[] = [];
  const out = await applyThroughGate(
    t.client,
    {
      act: actOf("A10", "edge"),
      releaseSha256: e.releaseSha256,
      keeperParams: {},
      ...(recoverStackId === null ? {} : { disclosed: { existingResources: new Set<string>(), recoverStackId } }),
    },
    { out: (l) => lines.push(l), approve: async () => true },
  );
  return { out, lines, card: lines.join("\n") };
}

const poolUntouched = (e: BootstrapEstate) => {
  expect(e.world.stacks.get(STACK_NAMES.edge)?.status).toBe("ROLLBACK_COMPLETE");
  expect(e.world.keptPools.get(POOL)?.protection).toBe("ACTIVE");
  expect(e.world.deletedStacks).toEqual([]);
  expect(e.world.poolCalls.filter((c) => /^(UpdateUserPool|DeleteUserPool) /.test(c))).toEqual([]);
};

describe("the administrator owns the sign-in pool before Edge is created", () => {
  it("permits a failed base creation to roll back and retains a settled pool through replacement", () => {
    const admin = TEMPLATES.find((t) => t.name === "base");
    if (!admin) throw new Error("missing administrator base");
    const pool = (loadTemplate(admin).Resources as Record<string, unknown>).UserPool as {
      DeletionPolicy?: string;
      UpdateReplacePolicy?: string;
      Properties?: { DeletionProtection?: string };
    };
    expect(pool.DeletionPolicy).toBe("RetainExceptOnCreate");
    expect(pool.UpdateReplacePolicy).toBe("Retain");
    expect(pool.Properties?.DeletionProtection).toBe("INACTIVE");
    expect(edgeTemplate.Resources.UserPool).toBeUndefined();
  });
});

describe("a failed initial Edge create", () => {
  it.each(["an unused pool", "a used pool", "a retained log bucket", "a closed window"] as const)(
    "denies Gate repair with %s",
    async (state) => {
      const e = new BootstrapEstate(CREATED);
      rolledBack(e, {
        ...(state === "a used pool" ? { pool: { users: [{ name: "wd-owner", status: "CONFIRMED" }] } } : {}),
        ...(state === "a retained log bucket" ? { logs: true } : {}),
      });
      const clock = state === "a closed window" ? { at: () => CREATED + 24 * HOUR } : { at };
      const { out, card } = await a10(e, EDGE_ID, clock);
      expect(out, card).toMatchObject({ state: "refused" });
      poolUntouched(e);
      expect(e.world.executed).toEqual([]);
      expect([...e.world.changeSets.values()].filter((change) => change.stack === STACK_NAMES.edge)).toEqual([]);
      if (state === "a retained log bucket") expect(e.world.keptBuckets.has(LOGS)).toBe(true);
    },
  );
});
