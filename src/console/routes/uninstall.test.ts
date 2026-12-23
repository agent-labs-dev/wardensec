import {
  GetObjectCommand,
  type GetObjectCommandInput,
  type GetObjectCommandOutput,
  ListObjectsV2Command,
  ListObjectVersionsCommand,
  PutObjectCommand,
  type PutObjectCommandInput,
  S3Client,
} from "@aws-sdk/client-s3";
import { mockClient } from "aws-sdk-client-mock";
import { describe, expect, it, vi } from "vitest";
import type { FoldState } from "../../authority/kernel/fold.js";
import type { CommandContext } from "../../cli/types.js";
import { eksRemovalScan, inventory } from "../../footprint/__fixtures__/uninstall.js";
import { previewStackStatus, readRetirePreview, retirePreviewKey } from "../../footprint/retire-preview.js";
import { uninstallPlan } from "../../footprint/uninstall-plan.js";
import { initialProgress, progressKey } from "../../footprint/uninstall-progress.js";
import { UNINSTALL_STACKS } from "../../install/removal-target.js";
import { createObsLogger } from "../../log.js";
import {
  Allowlists,
  ConsoleConfig,
  type LoadedConfig,
  PolicyFile,
  SOLO_APPROVALS,
  WardenConfig,
} from "../../model/config.js";
import { prepareConsole } from "../command.js";
import { consoleBlock, EDGE_REGION } from "../pages/__fixtures__/console.js";
import { uninstallPageState, uninstallSections } from "../pages/uninstall.js";
import type { RequestContext } from "../types.js";
import { readUninstall } from "./uninstall.js";

// (wiring audit 2, B5): the console as `warden console` builds it (prepareConsole) gives the Uninstall page its two
// reads: the newest `uninstall/<id>/progress.json` an uninstall wrote to the state bucket, and Defend's live items from
// the Defend ledger in the same bucket. Only S3 is replaced.

function loaded(install?: string): LoadedConfig {
  const config = WardenConfig.parse({
    instance_id: install,
    state: { bucket: `wardensec-state-123456789012-${install ?? "abcdefgh"}` },
    admission: { managers: ["system:serviceaccount:gitops:application-controller"] },
  });
  return {
    config: { ...config, console: ConsoleConfig.parse(consoleBlock("alb-cognito")) },
    policy: PolicyFile.parse({}),
    allowlists: Allowlists.parse({}),
    suppressions: [],
    invalid_suppressions: [],
    operators: { viewers: [], operators: [], admins: [], approvals: { ...SOLO_APPROVALS } },
    hashes: { config_hash: "0".repeat(64), suppressions_hash: "0".repeat(64), allowlists_hash: "0".repeat(64) },
    warnings: [],
  };
}

function bucket(o: { versionsFail?: boolean } = {}) {
  const objects = new Map<string, Uint8Array>();
  const err = (name: string, status: number) =>
    Object.assign(new Error(name), { name, $metadata: { httpStatusCode: status } });
  const mock = mockClient(S3Client);
  mock.on(GetObjectCommand).callsFake((input: GetObjectCommandInput) => {
    const bytes = objects.get(input.Key ?? "");
    if (bytes === undefined) throw err("NoSuchKey", 404);
    return {
      Body: { transformToByteArray: () => Promise.resolve(bytes) },
      ContentLength: bytes.byteLength,
      ETag: '"etag"',
    } as unknown as GetObjectCommandOutput;
  });
  mock.on(ListObjectsV2Command).callsFake((input: { Prefix?: string }) => ({
    Contents: [...objects.keys()].filter((k) => k.startsWith(input.Prefix ?? "")).map((Key) => ({ Key })),
    IsTruncated: false,
  }));
  // The Defend ledger: nothing written yet, so nothing is live; or a listing S3 refuses.
  mock.on(ListObjectVersionsCommand).callsFake(() => {
    if (o.versionsFail === true) throw err("AccessDenied", 403);
    return { Versions: [], DeleteMarkers: [], IsTruncated: false };
  });
  mock.on(PutObjectCommand).callsFake((input: PutObjectCommandInput) => {
    const key = input.Key ?? "";
    if (input.IfNoneMatch === "*" && objects.has(key)) throw err("PreconditionFailed", 412);
    objects.set(key, new Uint8Array(input.Body as Uint8Array));
    return { ETag: '"etag"' };
  });
  return {
    objects,
    versionPrefixes: () => mock.commandCalls(ListObjectVersionsCommand).map((call) => call.args[0].input.Prefix),
    restore: () => mock.restore(),
  };
}

const log = createObsLogger({ level: "silent" });
const ctx = (): CommandContext => ({
  command: { name: "console" },
  log,
  config: loaded(),
  env: { AWS_REGION: EDGE_REGION },
});
const PREFIX = "wardensec/wardensec";
const progressOf = (id: string) => {
  const plan = uninstallPlan({
    inventory: inventory({ defend: false, members: false }),
    defend: { on: false, live_items: 0 },
  });
  return initialProgress(plan, { uninstall_id: id, at: "2026-10-23T10:00:00Z", decommission: "in_force" });
};

describe("the console's Uninstall reads", () => {
  it("prepareConsole reads the newest progress an uninstall wrote, and the Uninstall page draws it", async () => {
    const b = bucket();
    try {
      const older = progressOf("01JAB3C4D5E6F7G8H9J0K1M2N3");
      const started = progressOf("01JAB3C4D5E6F7G8H9J0K1M2N4");
      const newer = {
        ...started,
        state: "stopped" as const,
        steps: started.steps.map((s) => (s.status === "pending" ? { ...s, status: "not_started" as const } : s)),
      };
      b.objects.set(`${PREFIX}/${progressKey(older.uninstall_id)}`, new TextEncoder().encode(JSON.stringify(older)));
      b.objects.set(`${PREFIX}/${progressKey(newer.uninstall_id)}`, new TextEncoder().encode(JSON.stringify(newer)));
      // A key that only looks like one is never read as the newest.
      b.objects.set(`${PREFIX}/uninstall/ZZZ/progress.json`, new TextEncoder().encode("{}"));
      const { deps } = await prepareConsole(ctx());
      expect(deps.uninstall).toBeDefined();
      expect(await deps.uninstall?.progress()).toEqual(newer);
      expect(await deps.uninstall?.defendLive()).toBe(0);
      const view = await readUninstall({ deps, now: new Date(), identity: { key: "k" } } as unknown as RequestContext);
      expect(view.progress).toEqual({ kind: "read", value: newer });
    } finally {
      b.restore();
    }
  });

  // Defend was never turned on in this bucket, so a Defend ledger that cannot be listed holds nothing; the same failed
  // listing once Defend has been on is "not read" (the describe below).
  it("says none started and leaves holdings unread when the inventory is unavailable", async () => {
    const b = bucket({ versionsFail: true });
    try {
      const { deps } = await prepareConsole(ctx());
      expect(await deps.uninstall?.progress()).toBeNull();
      const view = await readUninstall({ deps, now: new Date(), identity: { key: "k" } } as unknown as RequestContext);
      expect(view.progress).toEqual({ kind: "read", value: null });
      expect(view.defend).toEqual({ kind: "unread" });
    } finally {
      b.restore();
    }
  });
});

// An install where Defend was never turned on has no Defend stack and no verifier, so nothing can be held: a ledger the
// console cannot read there is no reason to refuse the plan.
// The scan's inventory, or with no scan the stacks the install service verified for `warden uninstall --wait`, shows
// the Defend stack absent. Once Defend has been on, a ledger that cannot be read still refuses it.
describe("what Defend holds when Defend was never on", () => {
  const defendStatus = (on: boolean, off_by: string | null = null) => ({
    on: on ? { classes: [] } : null,
    off_by,
    pending: [],
  });
  const view = (defend: ReturnType<typeof defendStatus>, live: () => Promise<number | null>, scan = eksRemovalScan()) =>
    readUninstall({
      deps: {
        log: { debug: () => undefined, warn: () => undefined },
        footprint: async () => scan,
        authority: {
          fold: async () => ({ degraded: null, defend, install_records: { decommissions: [] }, trust: {} }),
          keeperOf: () => null,
        },
        uninstall: { defendLive: live, progress: async () => null },
        intents: { issue: () => "t" },
      },
      now: new Date(),
      identity: { key: "k" },
    } as unknown as RequestContext);
  const denied = () => Promise.reject(Object.assign(new Error("AccessDenied"), { name: "AccessDenied" }));

  it("neither plans on nor shows as current an inventory found on a listing cut short", async () => {
    const gapped = { ...eksRemovalScan(), inventory_listing_gap: "A newer inventory may be missing." };
    expect((await view(defendStatus(true), async () => 0, gapped)).inventory).toEqual({ kind: "unread" });
    expect((await view(defendStatus(true), async () => 0)).inventory).toMatchObject({ kind: "read" });
  });

  it("holds nothing when Defend was never on and its ledger cannot be read", async () => {
    expect((await view(defendStatus(false), denied)).defend).toEqual({
      kind: "read",
      value: { on: false, live_items: 0 },
    });
  });

  it.each([
    [true, false],
    [false, false],
    [true, true],
  ])("uses verified absence (%s) only without a scan (scan present: %s)", async (verified, scanned) => {
    let previewReads = 0;
    const release = "a".repeat(64);
    const result = await readUninstall({
      deps: {
        log: { debug: () => undefined, warn: () => undefined },
        footprint: async () => (scanned ? inventory() : null),
        authority: {
          fold: async () => ({
            degraded: null,
            epoch: 1,
            install: { generation: 1 },
            defend: defendStatus(false),
            trust: { adopted: { release_sha256: release } },
            install_records: { decommissions: [] },
          }),
          // The pod still runs the release before a newer adoption whose chart did not apply.
          release: { release_sha256: "c".repeat(64) },
          keeperOf: () => "keeper",
        },
        uninstall: {
          independentTargets: () => {
            previewReads++;
            return Promise.resolve(
              verified
                ? {
                    region: "us-east-1",
                    issued_ms: Date.now() - 60_000,
                    expires_ms: Date.now() + 540_000,
                    singleAccount: true,
                    statuses: { "wardensec-hub": "CREATE_COMPLETE" },
                    targets: {
                      "wardensec-hub":
                        "arn:aws:cloudformation:us-east-1:111111111111:stack/wardensec-hub/00000000-0000-0000-0000-000000000001",
                      "wardensec-defend": null,
                      "wardensec-member-defend": null,
                    },
                  }
                : null,
            );
          },
          defendLive: denied,
          progress: async () => null,
        },
        intents: { issue: () => "t" },
      },
      now: new Date(),
      identity: { key: "k" },
    } as unknown as RequestContext);
    expect(previewReads).toBe(1);
    const html = uninstallSections(result);
    expect(html.includes("/authority/install.decommission/draft")).toBe(verified && !scanned);
    expect(html.includes("Defend has never been turned on")).toBe(verified && !scanned);
    expect(html.includes("could not read what Defend is holding")).toBe(!verified || scanned);
    // The decommission names the adopted release, the one the gate and the terminal hold it to.
    expect(result.release_sha256).toBe(release);
    expect(html.includes("c".repeat(64))).toBe(false);
  });

  it.each([true, false])("requires independent stack absence (%s) for a verifying preparation", async (absent) => {
    const id = "b".repeat(64);
    const result = await readUninstall(
      {
        deps: {
          log: { debug: () => undefined, warn: () => undefined },
          footprint: async () => null,
          authority: {
            fold: async () => ({
              degraded: null,
              status: "folded",
              epoch: 1,
              install: { generation: 1 },
              defend: defendStatus(false),
              decisions: [
                {
                  kind: "defend.enable",
                  status: "applied",
                  source: "hub",
                  cls: "defend",
                  seq: 4,
                  body_sha256: id,
                  defend_preparation_expires_ms: Date.now() + 60_000,
                },
              ],
              trust: { adopted: { release_sha256: "a".repeat(64) } },
              install_records: { decommissions: [] },
            }),
            keeperOf: () => "keeper",
          },
          uninstall: {
            independentTargets: async () =>
              absent
                ? {
                    region: "us-east-1",
                    singleAccount: true,
                    issued_ms: Date.now() - 1000,
                    expires_ms: Date.now() + 540_000,
                    statuses: { "wardensec-hub": "CREATE_COMPLETE" },
                    targets: {
                      "wardensec-hub":
                        "arn:aws:cloudformation:us-east-1:111111111111:stack/wardensec-hub/00000000-0000-0000-0000-000000000001",
                      "wardensec-defend": null,
                      "wardensec-member-defend": null,
                    },
                  }
                : null,
            defendLive: denied,
            progress: async () => null,
          },
          intents: { issue: () => "t" },
        },
        now: new Date(),
        identity: { key: "k" },
      } as unknown as RequestContext,
      { kind: "verifying" },
    );
    const html = uninstallSections(result);
    expect(html.includes("defend_holds_unread")).toBe(!absent);
    expect(html.includes("/authority/install.decommission/draft")).toBe(absent);
  });

  it.each([
    "prepare",
    "active",
    "unknown",
    "missing",
    "expired",
    "in progress",
    "active observation",
    "confirmed stacks",
    "member stack",
    "cluster stack",
    "member inventory",
    "held resource",
    "prior activation",
    "legacy enable",
    "disabled",
  ])("requires a fresh prepare-only stack reading and no activation history (%s)", async (scenario) => {
    const now = 1_000_000;
    const release = "a".repeat(64);
    const scope = { region: EDGE_REGION, account: "111111111111", partition: "aws", install: "q2r3s4t5" };
    const names = ["wardensec-hub", "wardensec-defend"];
    if (scenario === "member stack") names.push("wardensec-member-defend");
    if (scenario === "cluster stack") names.push("wardensec-defend-cluster-extra");
    const targets = Object.fromEntries(
      [...UNINSTALL_STACKS, ...names].map((name) => [
        name,
        names.includes(name)
          ? `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/${name}/00000000-0000-4000-8000-000000000001`
          : null,
      ]),
    );
    const statuses = Object.fromEntries(names.map((name) => [name, "CREATE_COMPLETE"]));
    statuses["wardensec-defend"] =
      (
        {
          active: "ACTIVE_CREATE_COMPLETE",
          unknown: "UNKNOWN_CREATE_COMPLETE",
          missing: "CREATE_COMPLETE",
          "in progress": "PREPARE_UPDATE_IN_PROGRESS",
        } as Record<string, string>
      )[scenario] ?? "PREPARE_CREATE_COMPLETE";
    const preview = readRetirePreview(
      Buffer.from(
        JSON.stringify({
          release,
          singleAccount: false,
          targets,
          statuses,
          at: scenario === "expired" ? 0 : now,
        }),
      ),
      scope,
      release,
      now,
    );
    const preparation = {
      kind: "defend.enable",
      source: "hub",
      cls: "defend",
      status: "applied",
      body_sha256: "b".repeat(64),
      defend_preparation_expires_ms: now + 1,
    };
    const decisions: object[] = [preparation];
    if (scenario === "prior activation") decisions.unshift({ ...preparation, defend_activation_expires_ms: now - 1 });
    if (scenario === "legacy enable") decisions.unshift({ ...preparation, defend_preparation_expires_ms: undefined });
    const live = vi.fn(denied);
    const scan = inventory({
      defend: scenario === "held resource",
      members: scenario === "member inventory",
      ecs: true,
    });
    const state = {
      status: "folded",
      degraded: null,
      epoch: 1,
      install: { generation: 1, instance_id: scope.install },
      defend: defendStatus(false, scenario === "disabled" ? "d".repeat(64) : null),
      decisions,
      trust: { adopted: { release_sha256: release } },
      install_records: { decommissions: [] },
    } as unknown as FoldState;
    const observed = scenario === "confirmed stacks" ? { kind: "verifying", stacks: "confirmed" } : { kind: "partial" };
    const result = await readUninstall(
      {
        deps: {
          log: { debug: () => undefined, warn: () => undefined },
          footprint: async () => scan,
          authority: {
            fold: async () => state,
            keeperOf: () => "keeper",
          },
          uninstall: { independentTargets: async () => preview, defendLive: live, progress: async () => null },
          intents: { issue: () => "t" },
        },
        now: new Date(now),
        identity: { key: "k" },
      } as unknown as RequestContext,
      scenario === "active observation" ? { kind: "active", stacks: "confirmed" } : observed,
    );
    const clean = scenario === "prepare";
    expect(live).toHaveBeenCalledTimes(clean ? 0 : 1);
    expect(result.defend).toEqual(clean ? { kind: "read", value: { on: false, live_items: 0 } } : { kind: "unread" });
    const html = uninstallSections(result);
    expect(html.includes("defend_holds_unread")).toBe(!clean);
    expect(html.includes("/authority/install.decommission/draft")).toBe(clean);
    if (clean) expect(html).toContain(targets["wardensec-defend"]);
  });

  it.each([
    [null, false],
    [null, true],
    ["ROLLBACK_COMPLETE", false],
    ["ROLLBACK_COMPLETE", true],
  ] as const)(
    "checks live holds after activation stops before the hub update (member %s, listing denied %s)",
    async (member, versionsFail) => {
      const now = 1_000_000;
      const release = "a".repeat(64);
      const account = "123456789012";
      // The hub still has DefendEnabled=no. The retire service qualifies only prepare, so an active
      // Defend stack has an ordinary settled status even when the member stack rolled back.
      const scan = eksRemovalScan({ account, region: EDGE_REGION });
      const install = scan.install_id;
      const statuses: Record<string, string> = {
        "wardensec-hub": "CREATE_COMPLETE",
        "wardensec-defend": previewStackStatus("UPDATE_COMPLETE", false),
      };
      if (member) statuses["wardensec-member-defend"] = member;
      const targets = Object.fromEntries(
        UNINSTALL_STACKS.map((name) => [
          name,
          statuses[name]
            ? `arn:aws:cloudformation:${EDGE_REGION}:${account}:stack/${name}/00000000-0000-4000-8000-000000000001`
            : null,
        ]),
      );
      const b = bucket({ versionsFail });
      try {
        b.objects.set(
          retirePreviewKey(install),
          Buffer.from(JSON.stringify({ release, singleAccount: false, targets, statuses, at: now })),
        );
        const { deps } = await prepareConsole({ ...ctx(), config: loaded(install) });
        const result = await readUninstall(
          {
            deps: {
              log,
              footprint: async () => scan,
              authority: {
                fold: async () => ({
                  status: "folded",
                  degraded: null,
                  epoch: 1,
                  install: { generation: 1, instance_id: install, hub_account_id: account },
                  defend: defendStatus(true),
                  trust: { adopted: { release_sha256: release } },
                  install_records: { decommissions: [] },
                }),
                keeperOf: () => "keeper",
              },
              uninstall: deps.uninstall,
              intents: { issue: () => "t" },
            },
            now: new Date(now),
            identity: { key: "k" },
          } as unknown as RequestContext,
          { kind: "partial", stacks: "partial" },
        );
        expect(result.stackPreview?.targets).toEqual(targets);
        const prefix = `wardensec/${install}/defend/`;
        expect(b.versionPrefixes()).toEqual(
          versionsFail ? [`${prefix}head.json`] : [`${prefix}head.json`, `${prefix}ledger/`],
        );
        expect(result.defend).toEqual(
          versionsFail ? { kind: "unread" } : { kind: "read", value: { on: true, live_items: 0 } },
        );
        expect(uninstallPageState(result).kind).toBe(versionsFail ? "blocked_defend" : "signable");
        const html = uninstallSections(result);
        expect(html.includes("defend_holds_unread")).toBe(versionsFail);
        expect(html.includes("/authority/install.decommission/draft")).toBe(!versionsFail);
      } finally {
        b.restore();
      }
    },
  );

  // REMOVAL-SIGNED: the scan read every place but its stack places, so it alone cannot prove the
  // Defend stack absent. The fresh verified preview read those stacks directly: with Defend never turned on in the
  // signed records and no Defend stack row anywhere, holdings are proven none, and the view says never-enabled.
  it("closes a scan's unread stack gap with the verified preview when Defend was never on", async () => {
    const scan = eksRemovalScan();
    const gapped = {
      ...scan,
      unread: [{ source: "stack" as const, place: { account: "111111111111", region: "us-east-1" } }],
    };
    const result = await readUninstall({
      deps: {
        log: { debug: () => undefined, warn: () => undefined },
        footprint: async () => gapped,
        authority: {
          fold: async () => ({
            degraded: null,
            status: "folded",
            epoch: 1,
            install: { generation: 1 },
            defend: defendStatus(false),
            trust: { adopted: { release_sha256: "a".repeat(64) } },
            install_records: { decommissions: [] },
          }),
          keeperOf: () => "keeper",
        },
        uninstall: {
          independentTargets: async () => ({
            region: "us-east-1",
            issued_ms: Date.now() - 60_000,
            expires_ms: Date.now() + 540_000,
            singleAccount: true,
            statuses: { "wardensec-hub": "CREATE_COMPLETE" },
            targets: {
              "wardensec-hub":
                "arn:aws:cloudformation:us-east-1:111111111111:stack/wardensec-hub/00000000-0000-0000-0000-000000000001",
              "wardensec-defend": null,
              "wardensec-member-defend": null,
            },
          }),
          defendLive: denied,
          progress: async () => null,
        },
        intents: { issue: () => "t" },
      },
      now: new Date(),
      identity: { key: "k" },
    } as unknown as RequestContext);
    expect(result.defend).toEqual({ kind: "read", value: { on: false, live_items: 0 } });
    expect(result.defendNeverEnabled).toBe(true);
    expect(result.genesis).toEqual({ kind: "read", value: "founded" });
    expect(result.installId).toBe(gapped.install_id);
    const page = uninstallSections(result);
    expect(page).toContain("Defend has never been turned on for this install");
    expect(page).not.toContain("defend_holds_unread");
  });

  it("is not read when Defend is on, or was turned off, and its ledger cannot be read", async () => {
    expect((await view(defendStatus(true), denied)).defend).toEqual({ kind: "unread" });
    expect((await view(defendStatus(false, "f".repeat(64)), denied)).defend).toEqual({ kind: "unread" });
  });

  it("refuses unread holdings for a deployed Defend stack even without an applied enable", async () => {
    expect((await view(defendStatus(false), denied, inventory())).defend).toEqual({ kind: "unread" });
    expect((await view(defendStatus(false), async () => null)).defend).toEqual({ kind: "unread" });
  });

  const onWith = (head: Uint8Array | null | "throws", live: () => Promise<number | null>) =>
    readUninstall({
      deps: {
        log: { debug: () => undefined, warn: () => undefined },
        authority: {
          fold: async () => ({
            degraded: null,
            defend: defendStatus(true),
            install_records: { decommissions: [] },
            trust: {},
          }),
          keeperOf: () => null,
        },
        store: {
          state: {
            scope: "wardensec",
            getBytes: () => (head === "throws" ? Promise.reject(new Error("read failed")) : Promise.resolve(head)),
          },
        },
        uninstall: { defendLive: live, progress: async () => null },
        intents: { issue: () => "t" },
      },
      now: new Date(),
      identity: { key: "k" },
    } as unknown as RequestContext);

  it("refuses an unread ledger even when Defend is on and no head is visible", async () => {
    expect((await onWith(null, denied)).defend).toEqual({ kind: "unread" });
  });

  it("is not read when the refused listing sits beside a head, a head that cannot be read, or another failure", async () => {
    expect((await onWith(new TextEncoder().encode("{}"), denied)).defend).toEqual({ kind: "unread" });
    expect((await onWith("throws", denied)).defend).toEqual({ kind: "unread" });
    expect((await onWith(null, () => Promise.reject(new Error("the listing passed its bound")))).defend).toEqual({
      kind: "unread",
    });
    // A ledger that does not verify stays not read, whatever the head says.
    expect((await onWith(null, () => Promise.resolve(null))).defend).toEqual({ kind: "unread" });
  });

  it("counts what the ledger holds whenever it can be read", async () => {
    expect((await view(defendStatus(false), () => Promise.resolve(2))).defend).toEqual({
      kind: "read",
      value: { on: false, live_items: 2 },
    });
  });
});
