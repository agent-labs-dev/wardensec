import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { outcomeBytes, outcomeIndexBytes, outcomeIndexKey, outcomeKey } from "../applier/outcome.js";
import { clusterChoiceWords } from "../authority/cluster-choice-words.js";
import type { FoldState } from "../authority/kernel/fold.js";
import { type DefendDeployment, PROTECTED_LIST_REMEDY } from "../gate/defend-deployment.js";
import type { DeploymentIntent } from "../install/deployment-intent.js";
import { deploymentIntentSetSha256, deploymentIntentSha256 } from "../install/deployment-intent.js";
import { keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { deploymentLine, deploymentOf, deploymentText, observedDefend } from "./defend-deployment.js";
import { consoleDeploymentEvidence, verifyConsoleDelivery } from "./deployment-evidence.js";
import { attackStripHtml, railBadgeHtml } from "./html.js";
import { readFailed } from "./model/read-model.js";
import { HEALTH_NONE, needsPerson, tileRow } from "./pages/health.js";
import type { RequestContext } from "./types.js";
import { dateTimeWords } from "./words/when.js";

const NOW = Date.parse("2026-01-02T12:00:00Z");
const RECORD = "a".repeat(64);
const folded = {
  degraded: null,
  defend: { on: { by: RECORD, since_ms: NOW - 5000 }, pending: [], off_by: null },
} as unknown as FoldState;
const noStack: DefendDeployment = { stacks: "absent", at_ms: NOW, record: RECORD, since_ms: null };
const refused: DefendDeployment = {
  ...noStack,
  issue: { code: "GATE_PARAM_NOT_READ", detail: "more than 4 control-plane subnets (found 6)" },
};
const confirmed: DefendDeployment = { ...noStack, stacks: "confirmed", since_ms: NOW - 4000 };

describe("Defend deployment readback", () => {
  it("requires a deployment reading after the signed request", async () => {
    const heartbeat = vi.fn(async () => NOW);
    const status = await observedDefend(folded, noStack, heartbeat, NOW);
    expect(deploymentLine(status)).toContain("is not deployed");
    expect(deploymentLine(status)).toContain("2 Jan 2026, 12:00 UTC");
    expect(deploymentLine(status)).not.toContain("On.");
    expect(heartbeat).not.toHaveBeenCalled();
  });

  it.each(["absent", "partial"] as const)(
    "carries the same refusal and remedy into Health with %s stacks",
    async (stacks) => {
      const status = await observedDefend(folded, { ...refused, stacks }, async () => null, NOW);
      expect(deploymentLine(status)).toMatch(/GATE_PARAM_NOT_READ.*found 6.*AWS administrator/);
      const tiles = tileRow(HEALTH_NONE, null, null, false, null, null, NOW, true, status);
      expect(tiles).toMatch(/Defend.*Failing.*GATE_PARAM_NOT_READ.*found 6/);
      const rows = needsPerson(HEALTH_NONE, null, [], [], null, null, status);
      expect(status.next).toBeUndefined();
      for (const html of [deploymentLine(status), rows]) expect(html).not.toContain("warden defend on");
      expect(rows).toContain('href="/runbooks/R-defend-selfcheck"');
      expect(rows.match(/data-defend-deployment="refused"/g)).toHaveLength(1);
      expect(rows).not.toMatch(/Not checked|Not due yet|being set up/);
    },
  );

  it("offers a read-only command when the deployment observation is unread", async () => {
    const observed = await observedDefend(folded, null, () => Promise.resolve(null), NOW);
    expect(observed.kind).toBe("read_failed");
    const rendered = deploymentLine(observed);
    expect(rendered).toContain('<code class="mono">warden defend readback</code>');
    expect(rendered).toContain("data-copy>Copy");
    expect(rendered).not.toContain("warden defend on");
  });

  it("preserves a contradictory confirmed deployment even when the preparation has settled", async () => {
    const prepared = {
      ...folded,
      status: "folded",
      defend: { ...folded.defend, on: null },
      decisions: [
        { kind: "defend.enable", status: "applied", body_sha256: RECORD, defend_preparation_expires_ms: NOW + 1 },
      ],
    } as unknown as FoldState;
    const observed = await observedDefend(
      prepared,
      confirmed,
      () => Promise.resolve(null),
      NOW,
      () => Promise.resolve("settled"),
    );
    expect(observed).toMatchObject({ kind: "verifying", stacks: "confirmed" });
  });

  it("shows a forged positive Gate summary as unverified even with a current heartbeat", async () => {
    const beat = vi.fn(async () => NOW - 1000);
    const verify = (approval: string) =>
      consoleDeploymentEvidence(
        approval,
        { account: "123456789012", region: "eu-west-1" },
        async () => null,
        {
          describeStackEvents: vi.fn(),
        },
        true,
        { body: async () => null, now: NOW },
      );
    const result = await observedDefend(folded, confirmed, beat, NOW, verify);
    expect(deploymentLine(result)).toContain('<code class="mono">warden defend readback</code>');
    expect(deploymentLine(result)).toContain("data-copy>Copy");
    expect(deploymentLine(result)).toContain("AWS identity and Region");
    expect(deploymentLine(result)).not.toContain("Run warden defend on again");
    expect(result).toMatchObject({
      kind: "verifying",
      words:
        "Could not verify Defend deployment now. If the deployment evidence is permanently lost, an administrator can choose signed removal in the console.",
    });
    expect(beat).not.toHaveBeenCalled();
  });

  it.each(["delivered", "watching", "settled", "rolled_back"] as const)(
    "keeps the Gate's %s release claim unverified without workload evidence",
    async (phase) => {
      const release = "b".repeat(64);
      const view = { at_ms: NOW, adoption: { record_sha256: RECORD, release_sha256: release, phase } } as Parameters<
        typeof verifyConsoleDelivery
      >[0];
      const current = { body_sha256: RECORD, release_sha256: release };
      expect(await verifyConsoleDelivery(view, current)).toMatchObject({
        adoption: { phase: "applying" },
        proofDetail: expect.stringContaining("recorded by the Gate"),
      });
      const org = await verifyConsoleDelivery(view, current, undefined, true);
      expect(org?.proofDetail).toContain("Ask the installation administrator");
      expect(org?.proofDetail).not.toContain("upgrade --to");
      if (phase !== "rolled_back")
        expect(await verifyConsoleDelivery(view, current, async () => "settled")).toMatchObject({
          adoption: { phase: "applying" },
          proofDetail: expect.stringContaining("Workload delivery is not verified"),
        });
    },
  );

  it("prescribes removal only for a proven incomplete expired activation", async () => {
    const expired = {
      ...folded,
      status: "folded",
      decisions: [{ body_sha256: RECORD, defend_activation_expires_ms: NOW }],
    } as unknown as FoldState;
    for (const result of ["recorded", "unverified"] as const) {
      const observed = await observedDefend(
        expired,
        confirmed,
        () => Promise.resolve(NOW - 1000),
        NOW,
        () => Promise.resolve(result),
      );
      expect(observed.kind).toBe("verifying");
      expect(deploymentLine(observed)).toContain('<code class="mono">warden defend readback</code>');
      expect(observed.words).not.toContain("uninstall");
    }
    const unread = await observedDefend(
      expired,
      null,
      () => Promise.resolve(NOW - 1000),
      NOW,
      () => Promise.reject(new Error("unread outcome")),
    );
    expect(unread.words).toContain("Could not verify Defend deployment now.");
    expect(unread.words).not.toContain("uninstall");
    const result = await observedDefend(
      expired,
      { ...noStack, stacks: "partial" },
      () => Promise.resolve(null),
      NOW,
      () => Promise.resolve("partial"),
    );
    expect(result.words).toContain("The Defend activation approval expired.");
    expect(result.words).toContain("sign a new Defend deployment plan");
  });

  it("requires both protected indexes and an event for each exact token", async () => {
    const ledger = new Ledger();
    const keeper = newKey(keeperId(1));
    ledger.genesis([keeper]);
    const scope = { account: "123456789012", region: "eu-west-1" };
    const name = "wardensec-defend";
    const stack = `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/${name}/fixture`;
    const token = "wardensec-0123456789abcdef";
    const intent: DeploymentIntent = {
      v: 2,
      ...scope,
      install_id: "abcd2345",
      target: { kind: "stack", name },
      release_sha256: "1".repeat(64),
      template_sha256: "2".repeat(64),
      before_sha256: "3".repeat(64),
      nonce: "4".repeat(64),
      code: {},
      parameters: {},
    };
    const hash = deploymentIntentSha256(intent);
    const first = ledger.put(
      "defend.enable",
      keeper.keeper,
      { defend_deployment: { stage: "prepare", deployment_intents_sha256: deploymentIntentSetSha256([hash]) } },
      { key: keeper },
    );
    const second = ledger.put(
      "defend.enable",
      keeper.keeper,
      {
        defend_deployment: {
          stage: "activate",
          deployment_intents_sha256: deploymentIntentSetSha256([hash]),
          preparation_sha256: first.body_sha256,
        },
      },
      { key: keeper },
    );
    const prep = first.body_sha256;
    const active = second.body_sha256;
    const signed = { body: async (key: string) => (key === prep ? first.body_c14n : second.body_c14n), now: NOW };
    const objects = new Map([
      [outcomeIndexKey(prep), outcomeIndexBytes(prep, [hash], null)],
      [outcomeIndexKey(active), outcomeIndexBytes(active, [hash], prep)],
      [outcomeKey(prep, hash), outcomeBytes(prep, intent, 1, stack, token, "2".repeat(64), "applied")],
      [outcomeKey(active, hash), outcomeBytes(active, intent, 2, stack, token, "2".repeat(64), "applied")],
    ]);
    const read = async (operation: string) =>
      consoleDeploymentEvidence(
        active,
        scope,
        async (key) => objects.get(key) ?? null,
        {
          describeStackEvents: vi.fn().mockResolvedValue({
            next: null,
            items: [
              {
                stackId: stack,
                logicalResourceId: name,
                resourceType: "AWS::CloudFormation::Stack",
                clientRequestToken: operation,
                resourceStatus: "UPDATE_COMPLETE",
              },
            ],
          }),
        },
        true,
        signed,
      );
    expect(await read("wardensec-1111111111111111")).toBe("recorded");
    expect(await read(token)).toBe("settled");
    const disable = ledger.put(
      "defend.disable",
      keeper.keeper,
      {
        member_deployment: { release_sha256: "a".repeat(64), apply: "b".repeat(64), expiry: null },
      },
      { key: keeper },
    );
    const digest = disable.body_sha256;
    objects.set(outcomeIndexKey(digest), outcomeIndexBytes(digest, [hash], null));
    objects.set(
      outcomeKey(digest, hash),
      outcomeBytes(digest, intent, 2, stack, token, intent.template_sha256, "applied"),
    );
    const events = {
      describeStackEvents: vi.fn().mockResolvedValue({
        next: null,
        items: [
          {
            stackId: stack,
            logicalResourceId: name,
            resourceType: "AWS::CloudFormation::Stack",
            clientRequestToken: token,
            resourceStatus: "UPDATE_COMPLETE",
          },
        ],
      }),
    };
    const get = async (key: string) => objects.get(key) ?? null;
    expect(
      await consoleDeploymentEvidence(digest, scope, get, events, false, {
        body: async () => disable.body_c14n,
        now: NOW,
      }),
    ).toBe("unverified");
    objects.delete(outcomeKey(prep, hash));
    expect(await read(token)).toBe("unverified");
  });

  it("requires recent stacks, fresh heartbeat and matching signed authority", async () => {
    const beat = vi.fn(async () => NOW - 1000);
    const settled = async () => "settled" as const;
    expect((await observedDefend(folded, confirmed, beat, NOW, settled)).kind).toBe("active");
    expect((await observedDefend(folded, { ...confirmed, record: null }, beat, NOW)).kind).toBe("verifying");
    expect((await observedDefend(folded, confirmed, async () => NOW - 4001, NOW, settled)).kind).toBe("verifying");
    expect((await observedDefend(folded, { ...noStack, stacks: "partial" }, beat, NOW)).kind).toBe("partial");
    expect((await observedDefend(folded, confirmed, beat, NOW + 4 * 60_000, settled)).words).toContain(
      "self-check is stale",
    );
    const stale = await observedDefend(folded, confirmed, beat, NOW + 21 * 60_000);
    expect(stale.kind).toBe("read_failed");
    expect(deploymentLine(stale)).toContain(dateTimeWords(NOW));
    expect((await observedDefend(folded, { ...noStack, at_ms: NaN }, beat, NOW)).kind).toBe("read_failed");
    expect((await observedDefend(folded, null, beat, NOW)).kind).toBe("read_failed");
  });

  it("shows what a running Defend needs seen to beside its state, and still reads it as active", async () => {
    const told = { ...confirmed, notices: ["Protected identity AROAEXAMPLEGONE00001 is <not> here."] };
    const beat = async () => NOW - 1000;
    const observed = await observedDefend(folded, told, beat, NOW, async () => "settled" as const);
    expect(observed).toMatchObject({ kind: "active", notices: told.notices });
    const html = deploymentLine(observed);
    expect(html).toContain("AROAEXAMPLEGONE00001 is &lt;not&gt; here.");
    expect(html.match(/data-defend-notice/g)).toHaveLength(1);
    const quiet = await observedDefend(folded, confirmed, beat, NOW, async () => "settled" as const);
    expect(quiet).not.toHaveProperty("notices");
  });

  it("points a protected list that grew too long at its own remedy, not at deploying again", async () => {
    const detail = `the member-defend stack has room for 64 protected principals ${PROTECTED_LIST_REMEDY}`;
    const long = { ...confirmed, issue: { code: "GATE_TEMPLATE_SHAPE" as const, detail } };
    const observed = await observedDefend(folded, long, async () => NOW - 1000, NOW);
    expect(observed).toMatchObject({ kind: "refused", issue: `GATE_TEMPLATE_SHAPE: ${detail}` });
    expect(observed.next).toBeUndefined();
    expect(deploymentLine(observed)).not.toContain("warden defend on");
  });

  it("ships no attack words in inactive status markup", () => {
    expect(railBadgeHtml({ attack: null }, "")).not.toContain("Under attack");
    expect(attackStripHtml({ kind: "ok", attack: null } as never)).not.toContain("Attack in progress");
  });

  it("shows the default all-cluster Watch choice before any cluster reader is enrolled", () => {
    expect(clusterChoiceWords([])).toBe("Clusters: All of them");
  });

  it("distinguishes not_deployed, deploying, running, and read_failed with source, timestamps, and last-known preservation", async () => {
    const neverDeployedLicensed = {
      status: "folded",
      degraded: null,
      decisions: [],
      defend: { on: null, pending: [{ path: "readback" }], off_by: null },
      license: { state: "valid", features: ["defend"] },
    } as unknown as FoldState;
    const neverDeployedUnlicensed = {
      status: "folded",
      degraded: null,
      decisions: [],
      defend: { on: null, pending: [{ path: "licence" }], off_by: null },
      license: { state: "valid", features: [] },
    } as unknown as FoldState;

    const notDeployed = await observedDefend(neverDeployedLicensed, null, async () => null, NOW);
    expect(notDeployed.kind).toBe("absent");
    expect(notDeployed.state).toBe("not_deployed");
    expect(notDeployed.words).toContain("Not deployed (licensed — ready to deploy)");
    expect(notDeployed.words).not.toContain("Could not verify");
    expect(notDeployed.words).not.toContain("again");
    expect(deploymentText(notDeployed)).not.toContain("deployment journal");
    expect(deploymentText(notDeployed)).toContain(dateTimeWords(NOW));

    const unlicensed = await observedDefend(neverDeployedUnlicensed, null, async () => null, NOW);
    expect(unlicensed.kind).toBe("absent");
    expect(unlicensed.state).toBe("not_deployed");
    expect(unlicensed.words).toContain("Not included in licence");

    const deploying = await observedDefend(
      folded,
      confirmed,
      async () => null,
      NOW,
      async () => "settled",
    );
    expect(deploying.kind).toBe("verifying");
    expect(deploying.state).toBe("deploying");
    expect(deploying.words).toContain("Deploying (started ");

    const running = await observedDefend(
      folded,
      confirmed,
      async () => NOW - 1000,
      NOW,
      async () => "settled",
    );
    expect(running.kind).toBe("active");
    expect(running.state).toBe("running");
    expect(running.words).toContain(`Running (verified ${dateTimeWords(NOW - 1000)})`);

    const err = Object.assign(new Error("AccessDenied"), { name: "AccessDenied" });
    const failed = await observedDefend(folded, null, async () => null, NOW + 60_000, undefined, {
      result: readFailed("defendDeployment", err, new Date(NOW + 60_000)),
      lastKnown: { state: "running", readAt: new Date(NOW).toISOString() },
    });
    expect(failed.kind).toBe("read_failed");
    expect(failed.state).toBe("read_failed");
    expect(failed.readCause).toBe("denied");
    expect(failed.words).toContain("Status unread (denied at ");
    expect(failed.words).toContain(`last known: running at ${dateTimeWords(NOW)}`);
    expect(deploymentText(failed)).not.toContain("deployment journal");

    // deploymentOf preserves lastKnown across a healthy read followed by a failing read.
    let shouldFail = false;
    const sharedDeps = {
      config: { installedScanner: true },
      defendDeployment: () => (shouldFail ? Promise.reject(err) : Promise.resolve(null)),
      store: { state: { getBytesWithEtag: () => Promise.resolve(null), scope: { install: "test" } } },
    };
    const firstCtx = { deps: sharedDeps, now: new Date(NOW) } as unknown as RequestContext;
    const firstObs = await deploymentOf(firstCtx, neverDeployedLicensed);
    expect(firstObs?.state).toBe("not_deployed");

    shouldFail = true;
    const secondCtx = { deps: sharedDeps, now: new Date(NOW + 120_000) } as unknown as RequestContext;
    const secondObs = await deploymentOf(secondCtx, neverDeployedLicensed);
    expect(secondObs?.state).toBe("read_failed");
    expect(secondObs?.lastKnown).toEqual({ state: "not_deployed", readAt: new Date(NOW).toISOString() });
    expect(secondObs?.words).toContain("last known: not_deployed at");
  });
});

it.each(["absent", "partial"] as const)(
  "offers a copyable retry in the refused deployment and its Health action with %s stacks",
  async (stacks) => {
    const issue = { code: "GATE_DEPLOY_NOT_SETTLED" as const, detail: "CREATE_FAILED on VerifierFunction" };
    const rejected = await observedDefend(folded, { ...noStack, stacks, issue }, async () => null, NOW);
    expect(rejected?.kind).toBe("refused");
    for (const html of [deploymentLine(rejected), needsPerson(HEALTH_NONE, null, [], [], null, null, rejected)]) {
      expect(html).toContain("Review the stack events");
      expect(html).toMatch(
        /class="terminal-command"><span class="muted">Runs on the setup machine with an AWS administrator session\.[\s\S]*?<code class="mono">warden defend on<\/code> <button type="button" data-copy>/,
      );
      expect(html.replace(/<span class="terminal-command">[\s\S]*?<\/button><\/span>/g, "")).not.toContain(
        "warden defend on",
      );
    }
  },
);

it("never suggests a retry for any network limit reported by the estate reader", async () => {
  const source = readFileSync("src/gate/defend-estate.ts", "utf8");
  const limits = Array.from(source.matchAll(/`(more than [^`]+)`/g), (m) =>
    m[1]?.replace(/\$\{SLOTS\}/g, "4").replace(/\$\{[^}]+\}/g, "6"),
  );
  expect(limits).toEqual(
    expect.arrayContaining([
      "more than 4 control-plane subnets (found 6)",
      "more than 4 control-plane route tables (found 6)",
    ]),
  );
  for (const detail of limits)
    for (const stacks of ["partial", "absent"] as const) {
      if (!detail) throw new Error("missing detail");
      const status = await observedDefend(
        folded,
        { ...noStack, stacks, issue: { code: "GATE_PARAM_NOT_READ", detail } },
        async () => null,
        NOW,
      );
      expect(status.kind, detail).toBe("refused");
      expect(status.next, detail).toBeUndefined();
      expect(deploymentLine(status)).not.toContain("warden defend on");
    }
});
