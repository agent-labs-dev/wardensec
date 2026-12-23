import { describe, expect, it, vi } from "vitest";
import { type FoldState, fold } from "../authority/kernel/fold.js";
import { a17ReadbackRecord } from "../authority/kernel/genesiscarry.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { sha256Hex } from "../model/primitives.js";
import { ACCOUNT, DAY, keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { defendTestLicense } from "../testing/license-keys.js";
import { a17Walk, READBACK_POLL_MS, READBACK_SETTLE_MS, READBACK_WAITING } from "./a17-walk.js";
import { defendReadback } from "./defend-on.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// the install service records the readback by a hub stack update (about 35 s live); the walk folded once at
// once and refused although the readback was recorded.

const KEYSET = "9".repeat(64);
const choice: Record<string, Json> = {
  classes: ["identity", "contain"],
  scope: { accounts: [ACCOUNT], clusters: [`arn:aws:eks:eu-west-1:${ACCOUNT}:cluster/prod-main`] },
  hold: [{ account_id: ACCOUNT, mode: "account" }],
  release_keyset_sha256: KEYSET,
  settings: { breakglass: [{ arn: `arn:aws:iam::${ACCOUNT}:role/Admin`, unique_id: "AROAEXAMPLEEXAMPLE01" }] },
};

function states(): { before: FoldState; after: FoldState } {
  const L = new Ledger();
  const g = L.genesis([newKey(keeperId(1))], undefined, {
    license: defendTestLicense(ACCOUNT, L.t - DAY),
    defend: choice,
  });
  const base = L.input();
  const after = fold(
    L.input({ commitments: { ...base.commitments, a17_readback: a17ReadbackRecord(g.hash) as string } }),
    L.now(0),
  );
  return { before: fold(base, L.now(0)), after };
}

async function walk(appearsOn: number | null, onRead?: () => void) {
  const { before, after } = states();
  let reads = 0;
  const slept: number[] = [];
  const said: string[] = [];
  const result = await a17Walk({
    reads: {
      fold: () => {
        reads += 1;
        onRead?.();
        return Promise.resolve({ state: appearsOn !== null && reads > appearsOn ? after : before });
      },
      principals: () => Promise.resolve({ unread: "not in this suite" }),
      whoCanChange: () => Promise.resolve({ identities: [], unread: [] } as never),
    },
    write: { ready: () => Promise.resolve({ ok: true }), recordReadback: () => Promise.resolve({ ok: true }) },
    ask: () => {
      expect(said.at(-1)).toContain(
        "With Defend, the install costs about $180.03 a month, including $48.01 for Defend. AWS list prices, us-east-1, schedule generated",
      );
      return Promise.resolve("yes");
    },
    say: (lines) => said.push(...lines),
    monthlyUsd: 48.01,
    installMonthlyUsd: 180.03,
    roots: [{ serial: 1, sha256: KEYSET }],
    sleep: (ms) => {
      slept.push(ms);
      return Promise.resolve();
    },
  });
  return { result, said, slept, reads };
}

describe("A17 waits for the hub update that carries the readback", () => {
  it("says the readback is recorded when it appears on the second read after the write", async () => {
    const { result, said, slept } = await walk(2);
    expect(said).toContain(READBACK_WAITING);
    expect(said).toContain("Readback recorded. The install service can now deploy Defend.");
    expect(slept).toEqual([READBACK_POLL_MS]);
    const why = result.decision.kind === "refuse" ? result.decision.why : "";
    expect(why).not.toMatch(/readback was recorded/);
  });

  it("refuses with the reason once the bound passes and the readback never appears", async () => {
    const { result, slept } = await walk(null);
    expect(result.decision.kind).toBe("refuse");
    const why = result.decision.kind === "refuse" ? result.decision.why : "";
    expect(why).toMatch(/^The readback was recorded, but after 120 s the signed records fold does not show/);
    expect(slept.reduce((a, b) => a + b, 0)).toBe(READBACK_SETTLE_MS);
  });

  it("counts the time each fold takes against the bound, not only the time asleep", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      const { result, slept } = await walk(null, () => vi.setSystemTime(Date.now() + 50_000));
      expect(result.decision.kind).toBe("refuse");
      expect(slept.length).toBeLessThan(READBACK_SETTLE_MS / READBACK_POLL_MS);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("combined Defend readback", () => {
  it("refuses an unread deployment input before asking for the readback", async () => {
    const { before } = states();
    const ask = vi.fn(async () => "yes");
    const recordReadback = vi.fn(async () => ({ ok: true as const }));
    const why = "A03's code record names no object version for wardensec-verifier.zip";
    const result = await a17Walk({
      reads: {
        fold: async () => ({ state: before }),
        principals: async () => ({ unread: "not in this suite" }),
        whoCanChange: async () => ({ identities: [], unread: [] }),
      },
      write: { ready: async () => ({ ok: true }), recordReadback },
      deploymentProblem: async () => why,
      ask,
      say: () => undefined,
      monthlyUsd: 48.01,
      installMonthlyUsd: 180.03,
      roots: [{ serial: 1, sha256: KEYSET }],
    });
    expect(result.decision).toEqual({ kind: "refuse", why });
    expect(ask).not.toHaveBeenCalled();
    expect(recordReadback).not.toHaveBeenCalled();
  });

  const capacity =
    "Defend will share Lambda concurrency. Ask AWS to raise the Concurrent executions quota before reserving capacity.";
  it.each(["yes", "no"])("binds %s to what the terminal showed before any write", async (answer) => {
    const { before, after } = states();
    const shown: string[] = [];
    const approve = vi.fn();
    const sign = vi.fn(() => {
      expect(approve).toHaveBeenCalledTimes(1);
      return Promise.resolve(null);
    });
    const write = vi.fn(() => {
      expect(approve).toHaveBeenCalledTimes(1);
      expect(sign).toHaveBeenCalledTimes(1);
      expect(approve).toHaveBeenCalledWith(before.install?.genesis_hash, sha256Hex(`${shown[0]}\n`));
      return Promise.resolve({ ok: true as const });
    });
    const ask = vi.fn(() => {
      expect(write).not.toHaveBeenCalled();
      const text = shown[0] ?? "";
      expect(text).toMatch(new RegExp(`^Proposed action scope: this account, ${ACCOUNT}\\.$`, "m"));
      // Settings this install never configured are left out, and the cost sits beside the scope it pays for.
      expect(text).not.toMatch(/Watchdog:|Hosts it may reach:|Model:/);
      expect(text).toMatch(/^Actions: .+\nCost: about /m);
      for (const line of [
        /^Clusters: All of them\. Defend action scope: arn:aws:eks:/m,
        /^Approvers: .+ \(1 passkey: (synced passkey|passkey on one device|verified hardware key) [0-9a-f]{12}\)/m,
        /^Alerts: ops@example\.invalid\.$/m,
        /^Break-glass identities: /m,
        /^Roles that may use the deploy role, read now: role\/ci-deployer\./m,
        /^One approver’s critical action waits /m,
        /Defend will share Lambda concurrency\./,
        /^Cost: about \$180\.03 per month/m,
      ])
        expect(text).toMatch(line);
      return Promise.resolve(answer);
    });
    const read = vi.fn().mockResolvedValueOnce({ state: before }).mockResolvedValue({ state: after });
    const result = await a17Walk({
      reads: {
        fold: read,
        principals: async () => ({ unread: "not in this suite" }),
        whoCanChange: async () => ({ identities: [], unread: [] }),
      },
      write: { ready: async () => ({ ok: true }), recordReadback: write },
      ask,
      prepareDeployment: sign,
      say: (lines) => shown.push(lines.join("\n")),
      review: {
        lines: (state) =>
          defendReadback(
            state,
            { withDefend: 180.03, defend: 48.01 },
            "ops@example.invalid",
            ACCOUNT,
            [{ arn: `arn:aws:iam::${ACCOUNT}:role/ci-deployer`, unique_id: "AROAEXAMPLEDEPLOYR01" }],
            capacity,
          ),
        approve,
      },
      monthlyUsd: 48.01,
      installMonthlyUsd: 180.03,
      roots: [{ serial: 1, sha256: KEYSET }],
    });
    expect(ask).toHaveBeenCalledTimes(1);
    expect(sign).toHaveBeenCalledTimes(answer === "yes" ? 1 : 0);
    expect(write).toHaveBeenCalledTimes(answer === "yes" ? 1 : 0);
    expect(approve).toHaveBeenCalledTimes(answer === "yes" ? 1 : 0);
    expect(result.decision.kind).toBe(answer === "yes" ? "proceed" : "refuse");
  });
});

describe("the Defend readback names every signed choice that is not the default", () => {
  const read = (state: FoldState) =>
    defendReadback(state, { withDefend: 180.03, defend: 48.01 }, "ops@example.invalid", ACCOUNT, []);

  it("stays fourteen lines on a default install", () => {
    const { before } = states();
    expect(read(before)).toHaveLength(14);
    expect(read(before).join("\n")).not.toMatch(/Also signed for Defend|Approval settings|Invited:/);
  });

  it("adds one line each for signed Defend settings, approval settings and the invited approver", () => {
    const { before } = states();
    const g = before.genesis as NonNullable<FoldState["genesis"]>;
    const defend = g.defend as NonNullable<typeof g.defend>;
    const changed = {
      ...before,
      genesis: {
        ...g,
        defend: {
          ...defend,
          settings: { ...defend.settings, other: { limits: {}, raise_class: [], deploy_assumers: [] } },
        },
        policy: [
          { key: "assurance.critical_hold", op: "set", value: 900 },
          { key: "assurance.solo_locks", op: "set", value: false },
          { key: "key_floor.defend", op: "set", subject: "identity", value: "attested_hardware" },
        ],
        invite: { keeper_id: "k2", email_hmac: "b".repeat(64), display: "Bea" },
        carry: { generation: 1, head_sha256: "c".repeat(64) },
      },
    } as unknown as FoldState;
    const text = read(changed).join("\n");
    expect(read(changed)).toHaveLength(17);
    expect(text).toContain("Also signed for Defend: limits, raise_class.");
    expect(text).toContain(
      "Approval settings: assurance.solo_locks, key_floor.defend[identity], the policy carried from generation 1.",
    );
    expect(text).toContain("Invited: Bea, who joins without the wait.");
  });
});
