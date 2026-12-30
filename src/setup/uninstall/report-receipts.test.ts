import { describe, expect, it } from "vitest";
import { afterGo, ID, JOURNAL, REGION, run, SECRETS_KEY, ZONE } from "../../../fixtures/setup/stopped-estate.js";
import { removalStackDigest } from "../../authority/kernel/kinds/removal-stacks.js";
import { inventory as sampleInventory } from "../../footprint/__fixtures__/uninstall.js";
import { uninstallPlan, uninstallPlanText } from "../../footprint/uninstall-plan.js";
import { SURVIVOR_SENTENCES } from "../../footprint/uninstall-words.js";
import { createRetire, createRetireKube } from "../../gate/retire/index.js";
import { WindowWorld } from "../../install/__fixtures__/deploy-window.js";
import { runtimeAwsCaller } from "../../install/aws-call.js";
import { STACK_NAMES } from "../../install/contract.js";
import { stackRows } from "../../install/removal-stack-binding.js";
import { retainedOps, signedClientOf, stoppedStoragePlan } from "../../install/retained.js";
import { uninstallPortsOf } from "../../install/uninstall-ports.js";
import { readRetire } from "../../install/uninstall-ports-model.js";
import { CREDS, jsonAnswer } from "../../testing/__fixtures__/awslite-fake.js";
import { ESTATE_ACCOUNT, ESTATE_NOW } from "../__fixtures__/bootstrap-estate.js";
import { memoryNamesIo, type RetainedWorld, retainedWorld } from "../__fixtures__/retained-estate.js";
import {
  CLAIM_UNCONFIRMED,
  defendHeldAgain,
  ORIGINAL_MACHINE,
  UNINSTALL_KUBE_METADATA_UNREAD,
  UNINSTALL_KUBERNETES_UNREAD,
} from "../uninstall-words.js";
import { executeUninstall, type StepRun } from "./execute.js";
import { uninstallCommand } from "./index.js";
import { batchRecorder, localApproval, nameProof, stoppedApproval } from "./local-approval.js";
import { type NameRow, readNames, writeNames } from "./names.js";
import {
  phaseReceiptLog,
  phaseReceiptsFile,
  REMOVAL_PHASES,
  readCompatibleRemovalReceipts,
  readPhaseReceipts,
  sanitizeReceiptText,
} from "./progress.js";
import { formatObservationStop, regionalCallerReport, removalCommand, renderRemovalReport } from "./read-report.js";
import { targetsJournal, UNINSTALL_STACKS } from "./targets.js";

const RUN_ID = "01JABCDEFGHJKMNPQRSTVWXYZ0";
const REF = "a".repeat(64);
const RELEASE = "b".repeat(64);
const STACK_DIGEST = "c".repeat(64);
const SCOPE = { install: ID, account: ESTATE_ACCOUNT, region: REGION, partition: "aws" } as const;

const emptyTargets = (): Record<string, string | null> =>
  Object.fromEntries(UNINSTALL_STACKS.map((name) => [name, null]));

describe("removal handover, reconciliation, receipts and reporting", () => {
  it("preserves RETIRE_INCOMPLETE verified done array and authorized next sentence end-to-end through gate handover", async () => {
    const head = createRetire({
      now: () => ESTATE_NOW,
      state: () =>
        Promise.resolve({
          running_release_sha256: RELEASE,
          commitments: { genesis: null, recovery: null },
          decommissions: [
            {
              body_sha256: REF,
              seq: 1,
              release_sha256: RELEASE,
              status: "in_force",
              from_ms: ESTATE_NOW - 60_000,
              effective_at_ms: ESTATE_NOW - 60_000,
              until_ms: ESTATE_NOW + 3_600_000,
              stack_digest: STACK_DIGEST,
              reason: "retire",
              recordedMs: ESTATE_NOW - 120_000,
            },
          ],
        }),
      verifyAttempt: () => Promise.resolve(),
      invokeKube: null,
      stacks: {
        exists: (name) => Promise.resolve(name === STACK_NAMES.edge || name === STACK_NAMES.defend),
        delete: (name) => Promise.resolve(name === STACK_NAMES.edge ? true : "pending"),
      },
    });

    const raw = await head({ decommission_ref: REF, step: "stacks" });
    expect(raw).toMatchObject({
      ok: false,
      code: "RETIRE_INCOMPLETE",
      done: ["stack wardensec-edge"],
      detail: "wardensec-defend is still deleting; run this step again",
    });
    const parsed = readRetire(raw, "Wardensec-Deploy");
    expect(parsed).toMatchObject({
      ok: false,
      code: "RetireIncomplete",
      done: ["stack wardensec-edge"],
      detail: "wardensec-defend is still deleting; run this step again",
    });

    const inv = sampleInventory();
    const plan = uninstallPlan({ inventory: inv, defend: { on: false, live_items: 0 } });
    const rawPorts = uninstallPortsOf({
      admin: {
        call: (service, action, input, output) => {
          const ok = (v: unknown) => Promise.resolve(output.parse(v));
          if (service === "cloudformation" && action === "DescribeStacks") {
            const asked = String(input.StackName);
            const name = asked.startsWith("arn:") ? asked.split("/")[1] : asked;
            return ok({
              Stacks: [
                {
                  StackName: name,
                  StackId: `arn:aws:cloudformation:us-east-1:111111111111:stack/${name}/11111111-1111-4111-8111-111111111111`,
                  StackStatus: "CREATE_COMPLETE",
                  Parameters: [{ ParameterKey: "InstallId", ParameterValue: plan.install_id }],
                  Outputs: [],
                },
              ],
            });
          }
          if (service === "cloudwatch" && action === "DescribeAlarms") return ok({ MetricAlarms: [] });
          if (service === "inspector2" && action === "GetSbomExport") return ok({ status: "CANCELLED" });
          if (service === "lambda" && action === "GetFunctionConcurrency")
            return ok({ ReservedConcurrentExecutions: 0 });
          if (service === "lambda" && action === "PutFunctionConcurrency") return ok({});
          if (service === "ec2" && action === "DescribeNatGateways") return ok({ NatGateways: [] });
          return Promise.reject(new Error(`unexpected aws call ${service}:${action}`));
        },
      },
      account: "111111111111",
      region: "us-east-1",
      inventory: inv,
      hub: {
        outputs: { StateBucketName: `wardensec-state-111111111111-${plan.install_id}` },
        parameters: { InstallId: plan.install_id },
      },
      decommissionRef: REF,
      retire: (req) => {
        if (req.step === "stacks") return head(req as Parameters<typeof head>[0]);
        return Promise.resolve({ ok: true, done: [] });
      },
      credentials: () => Promise.resolve(CREDS),
      transport: (req) => {
        const target = req.headers["x-amz-target"] ?? "";
        if (target === "AWSEvents.DescribeRule") return Promise.resolve(jsonAnswer({ State: "DISABLED" }));
        if (target === "AWSEvents.DisableRule") return Promise.resolve(jsonAnswer({}));
        return Promise.resolve(jsonAnswer({}));
      },
      identities: new Map(),
      targets: {
        ...emptyTargets(),
        [STACK_NAMES.edge]: `arn:aws:cloudformation:us-east-1:111111111111:stack/${STACK_NAMES.edge}/11111111-1111-4111-8111-111111111111`,
        [STACK_NAMES.defend]: `arn:aws:cloudformation:us-east-1:111111111111:stack/${STACK_NAMES.defend}/11111111-1111-4111-8111-111111111111`,
      },
      window: new WindowWorld("111111111111").port(),
      now: () => ESTATE_NOW,
      sleep: () => Promise.resolve(),
    });
    const ports = {
      ...rawPorts,
      writeProgress: () => Promise.resolve(),
      freezeWriters: () => Promise.resolve("removed" as const),
      drainReceipts: () => Promise.resolve(),
      stopScannerSchedule: () => Promise.resolve("removed" as const),
      mail: () => Promise.resolve(true),
      tagSearch: () => Promise.resolve([]),
    };

    const stackPlan = {
      ...plan,
      steps: plan.steps
        .filter((s) => s.action === "delete_stack" && s.by === "retire")
        .map((s, i) => ({ ...s, n: i + 1 })),
    };
    const printed: string[] = [];
    const result = await executeUninstall(ports, {
      print: (lines) => printed.push(...lines),
      plan: stackPlan,
      inventory: inv,
      uninstall_id: RUN_ID,
      decommission_in_force: true,
      approved: true,
    });
    expect(result.ok).toBe(false);
    const out = [...printed, ...result.lines].join("\n");
    expect(out).toContain("Verified completed before handover stop: stack wardensec-edge");
    expect(out).toContain("wardensec-defend is still deleting; run this step again");

    const kube = createRetireKube({
      now: () => ESTATE_NOW,
      install: ID,
      cluster: "prod",
      state: () =>
        Promise.resolve({
          running_release_sha256: RELEASE,
          commitments: { genesis: null, recovery: null },
          decommissions: [
            {
              body_sha256: REF,
              seq: 1,
              release_sha256: RELEASE,
              status: "in_force",
              from_ms: ESTATE_NOW - 60_000,
              effective_at_ms: ESTATE_NOW - 60_000,
              until_ms: ESTATE_NOW + 3_600_000,
              stack_digest: STACK_DIGEST,
              reason: "retire",
              recordedMs: ESTATE_NOW - 120_000,
            },
          ],
        }),
      sleep: () => Promise.resolve(),
      kube: {
        freeze: () => Promise.resolve(true),
        get: (r) => {
          if (r.kind === "Namespace")
            return Promise.resolve({ name: r.name, uid: "ns-1", version: "1", part: "wardensec", install: ID });
          if (r.name === "wardensec-a")
            return Promise.resolve({ name: r.name, uid: "uid-a", version: "1", part: "wardensec", install: ID });
          if (r.name === "wardensec-b")
            return Promise.resolve({
              name: r.name,
              uid: "uid-b-replaced",
              version: "2",
              part: "wardensec",
              install: ID,
            });
          return Promise.resolve(null);
        },
        contents: () =>
          Promise.resolve([
            {
              group: "apps",
              plural: "deployments",
              name: "wardensec-a",
              uid: "uid-a",
              version: "1",
              part: "wardensec",
              install: ID,
            },
            {
              group: "apps",
              plural: "deployments",
              name: "wardensec-b",
              uid: "uid-b",
              version: "1",
              part: "wardensec",
              install: ID,
            },
          ]),
        delete: () => Promise.resolve("deleted"),
      },
    });
    const kubeRaw = await kube({
      decommission_ref: REF,
      step: "cluster",
      commitments: { genesis: null, recovery: null },
      kube_cluster: "prod",
      kube_objects: ["prod/Deployment/wardensec/wardensec-a/uid-a", "prod/Deployment/wardensec/wardensec-b/uid-b"],
    });
    expect(kubeRaw).toMatchObject({
      ok: false,
      code: "RETIRE_INCOMPLETE",
      done: ["Deployment x1"],
    });
  });

  it("renders all seven removal phases R0 through R6 with distinct accepted, running, verified deleted and verified closed evidence", () => {
    const table: readonly {
      phase: (typeof REMOVAL_PHASES)[number];
      evidence: Parameters<typeof renderRemovalReport>[1];
      mustContain: readonly string[];
      mustExclude?: readonly string[];
    }[] = [
      {
        phase: "R0",
        evidence: {
          path: "signed",
          prerequisite: "Uninstall: not read. Warden could not read the install inventory or the ledger.",
          noChangesVerified: true,
          observedAt: "2026-11-30T08:00:00.000Z",
          command: removalCommand({ wait: true }),
        },
        mustContain: [
          "Uninstall: not read.",
          "Observed at 2026-11-30T08:00:00.000Z.",
          "Nothing was removed.",
          "warden uninstall --wait",
        ],
      },
      {
        phase: "R1",
        evidence: {
          path: "signed",
          paused: ["eventbridge scanner rule"],
          runningWriters: ["cluster admission"],
          unreadWriters: ["ecs scanner service"],
          retries: ["retry 2/3 after throttling"],
          command: removalCommand(),
        },
        mustContain: [
          "Confirmed paused: eventbridge scanner rule.",
          "Still running: cluster admission.",
          "Writers not verified: ecs scanner service.",
          "Retries: retry 2/3 after throttling.",
          "warden uninstall",
        ],
      },
      {
        phase: "R2",
        evidence: {
          path: "stopped",
          freezeChecks: ["eventbridge rule disabled", "gate stopped"],
          leaseOwner: "admin",
          leaseExpiry: "2026-11-30T08:15:00.000Z",
          recoveryPrerequisite: "Close the prior deploy window before retrying.",
          command: removalCommand({ recoverWindow: true }),
        },
        mustContain: [
          "Freeze checks completed: eventbridge rule disabled, gate stopped.",
          "Deploy window lease held by admin until 2026-11-30T08:15:00.000Z.",
          "Close the prior deploy window before retrying.",
          "warden setup recover --window",
        ],
        mustExclude: ["Uninstall finished."],
      },
      {
        phase: "R3",
        evidence: {
          path: "signed",
          completed: ["wardensec-edge"],
          accepted: ["wardensec-defend"],
          running: ["wardensec-cluster"],
          unknown: ["wardensec-hub-global"],
          waitingDependency: "wardensec-hub",
          command: removalCommand(),
        },
        mustContain: [
          "Verified removed: wardensec-edge.",
          "Accepted (not yet verified removed): wardensec-defend.",
          "Running: wardensec-cluster.",
          "Unknown outcome: wardensec-hub-global.",
          "Waiting on: wardensec-hub.",
        ],
      },
      {
        phase: "R4",
        evidence: {
          path: "signed",
          handoverDone: ["stack wardensec-edge"],
          receiptDisposition: "create receipts cleared",
          authorizedNext: "wardensec-defend is still deleting; run this step again",
          originalWorkstationRequired: true,
          command: removalCommand(),
        },
        mustContain: [
          "Verified completed before handover stop: stack wardensec-edge.",
          "Receipt disposition: create receipts cleared.",
          "wardensec-defend is still deleting; run this step again",
          ORIGINAL_MACHINE,
        ],
      },
      {
        phase: "R5",
        evidence: {
          path: "stopped",
          deletedStacks: ["wardensec-edge", "wardensec-hub"],
          unresolvedClose: ["deploy window on Wardensec-Deploy"],
          command: removalCommand(),
        },
        mustContain: [
          "Stacks confirmed deleted: wardensec-edge, wardensec-hub.",
          "Deploy close unverified: deploy window on Wardensec-Deploy.",
          "warden uninstall",
        ],
        mustExclude: ["Uninstall finished."],
      },
      {
        phase: "R6",
        evidence: {
          path: "stopped",
          completed: ["wardensec-base"],
          reconciledAbsent: ["Z0123456789ABC"],
          reconciledPendingKeys: [{ key: SECRETS_KEY, until: "2026-12-20T08:00:00.000Z" }],
          reportError: "disk full while pruning uninstall-names",
          command: removalCommand(),
        },
        mustContain: [
          "Z0123456789ABC: already absent.",
          `${SECRETS_KEY}: scheduled for deletion at 2026-12-20T08:00:00.000Z.`,
          "All approved infrastructure and close checks are verified complete; local report cleanup failed: disk full while pruning uninstall-names.",
          "Run warden uninstall again to finish local report cleanup without making AWS changes.",
        ],
        mustExclude: ["Still there: .", "Uninstall finished."],
      },
    ];

    expect(table.map((row) => row.phase)).toEqual([...REMOVAL_PHASES]);
    for (const row of table) {
      const rendered = renderRemovalReport(row.phase, row.evidence).join("\n");
      for (const expected of row.mustContain) expect(rendered, row.phase).toContain(expected);
      for (const forbidden of row.mustExclude ?? []) expect(rendered, row.phase).not.toContain(forbidden);
    }
  });

  it("formats every stop display case with observation distinction, preserved context and runnable command without invented flags", () => {
    const inv = sampleInventory();
    const cases: readonly {
      label: string;
      lines: readonly string[];
      mustContain: readonly string[];
    }[] = [
      {
        label: "regional caller unavailable",
        lines: regionalCallerReport("wardensec-hub-global"),
        mustContain: ["wardensec-hub-global", "Nothing was removed.", "warden uninstall"],
      },
      {
        label: "adopted release unknown on stopped entry",
        lines: renderRemovalReport("R0", {
          path: "stopped",
          prerequisite:
            "This install has its first signature, so its uninstall is the signed one, but this machine could not read which release it adopted: run `warden refresh`, then `warden uninstall`. Nothing was changed.",
          noChangesVerified: true,
          command: removalCommand({ refreshFirst: true }),
        }),
        mustContain: ["first signature", "Nothing was changed.", "warden refresh", "warden uninstall"],
      },
      {
        label: "inventory or ledger unreadable before start",
        lines: renderRemovalReport("R0", {
          path: "signed",
          prerequisite:
            "Uninstall: not read. Warden could not read the install inventory or the ledger. Nothing was started.",
          noChangesVerified: true,
          observedAt: "2026-11-30T08:00:00.000Z",
          command: removalCommand({ wait: true }),
        }),
        mustContain: ["Observed at 2026-11-30T08:00:00.000Z.", "Nothing was started.", "warden uninstall --wait"],
      },
      {
        label: "kubernetes evidence unreadable before start",
        lines: renderRemovalReport("R0", {
          path: "signed",
          prerequisite: UNINSTALL_KUBERNETES_UNREAD,
          noChangesVerified: true,
          observedAt: "2026-11-30T08:05:00.000Z",
          command: removalCommand(),
        }),
        mustContain: ["Observed at 2026-11-30T08:05:00.000Z.", "Nothing was removed.", "warden uninstall"],
      },
      {
        label: "kubernetes metadata unread during retire",
        lines: [UNINSTALL_KUBE_METADATA_UNREAD],
        mustContain: ["live Kubernetes metadata", "warden uninstall"],
      },
      {
        label: "stop claim unconfirmed before stack deletion",
        lines: [CLAIM_UNCONFIRMED],
        mustContain: ["No stack deletion was requested", "warden uninstall"],
      },
      {
        label: "defend holds unread before defend stack deletion",
        lines: [defendHeldAgain(null)],
        mustContain: ["could not read what Defend is holding", "warden uninstall"],
      },
      {
        label: "defend holds active before defend stack deletion",
        lines: [defendHeldAgain(2)],
        mustContain: ["Defend is holding 2 items", "warden uninstall"],
      },
      {
        label: "leftover names file unreadable",
        lines: formatObservationStop({
          observation: "the retained-resource journal is unavailable (EAGAIN)",
          observedAt: ESTATE_NOW,
          now: ESTATE_NOW + 120_000,
          unknown: "remaining retained resources",
          preserved: ["No retained resources were changed."],
          command: removalCommand(),
        }),
        mustContain: ["Observed at", "2m ago", "Unverified: remaining retained resources.", "warden uninstall"],
      },
      {
        label: "tagged survivors unreadable",
        lines: formatObservationStop({
          observation: "The remaining tagged resources could not be read.",
          observedAt: ESTATE_NOW,
          command: removalCommand(),
        }),
        mustContain: ["Observed at", "remaining tagged resources could not be read", "warden uninstall"],
      },
      {
        label: "plan refusal for defend unread",
        lines: uninstallPlanText(uninstallPlan({ inventory: inv, defend: null }), inv),
        mustContain: ["Defend", "could not read"],
      },
      {
        label: "plan refusal for defend active holds",
        lines: uninstallPlanText(uninstallPlan({ inventory: inv, defend: { on: true, live_items: 1 } }), inv),
        mustContain: ["Defend"],
      },
      {
        label: "plan keeps fence policy when attachments are unread",
        lines: uninstallPlanText(uninstallPlan({ inventory: inv, defend: { on: false, live_items: 0 } }), inv),
        mustContain: ["Warden keeps wd-FenceDenyPolicy because it could not verify every attachment."],
      },
      {
        label: "handover stop preserves done and next sentence",
        lines: renderRemovalReport("R4", {
          path: "signed",
          handoverDone: ["stack wardensec-edge"],
          authorizedNext: "Continue the approved runtime removal after the hub.",
          command: removalCommand(),
        }),
        mustContain: [
          "Verified completed before handover stop: stack wardensec-edge.",
          "Continue the approved runtime removal after the hub.",
        ],
      },
      {
        label: "close unverified after deleted stacks",
        lines: renderRemovalReport("R5", {
          path: "stopped",
          deletedStacks: ["wardensec-edge"],
          unresolvedClose: ["deploy window"],
          command: removalCommand({ recoverWindow: true }),
        }),
        mustContain: [
          "Stacks confirmed deleted: wardensec-edge.",
          "Deploy close unverified: deploy window.",
          "warden setup recover --window",
        ],
      },
      {
        label: "after-uninstall survivor readback command",
        lines: formatObservationStop({
          observation: "access-log bucket could not be verified.",
          observedAt: ESTATE_NOW,
          command: removalCommand({ afterUninstall: true }),
        }),
        mustContain: ["Observed at", "warden footprint --after-uninstall"],
      },
      {
        label: "report-only failure never prints empty remaining list",
        lines: renderRemovalReport("R6", {
          path: "stopped",
          completed: ["wardensec-hub"],
          reportError: "EIO on uninstall-names",
          command: removalCommand(),
        }),
        mustContain: [
          "All approved infrastructure and close checks are verified complete",
          "EIO on uninstall-names",
          "warden uninstall",
        ],
      },
      {
        label: "corrupt local receipt log reports unknown rather than finished",
        lines: renderRemovalReport("R6", {
          path: "signed",
          corruptReceipts: true,
          command: removalCommand(),
        }),
        mustContain: ["unknown state", "Completion is not claimed", "warden uninstall"],
      },
    ];

    expect(cases).toHaveLength(18);
    for (const c of cases) {
      const joined = c.lines.join("\n");
      for (const expected of c.mustContain) expect(joined, c.label).toContain(expected);
      expect(joined, c.label).not.toMatch(/warden uninstall --(?!wait\b)/);
      expect(joined, c.label).not.toContain("Still there: .");
    }
  });

  it("clears already-pending exact KMS key on signed path even when ListResourceTags throws KMSInvalidStateException", async () => {
    const keyArn = `arn:aws:kms:${REGION}:${ESTATE_ACCOUNT}:key/${SECRETS_KEY}`;
    const deletionDate = ESTATE_NOW + 20 * 86_400_000;
    const calls: string[] = [];
    const notices: string[] = [];
    const identities = new Map<string, string | null>([
      [JSON.stringify(["AWS::KMS::Key", SECRETS_KEY, REGION, ID]), keyArn],
    ]);
    const transport: RetainedWorld["transport"] = (req) => {
      const target = req.headers["x-amz-target"] ?? "";
      calls.push(target);
      if (target === "TrentService.DescribeKey") {
        return Promise.resolve(
          jsonAnswer({
            KeyMetadata: {
              Arn: keyArn,
              KeyId: SECRETS_KEY,
              KeyState: "PendingDeletion",
              DeletionDate:
                calls.filter((call) => call === "TrentService.DescribeKey").length > 1
                  ? deletionDate / 1000
                  : undefined,
            },
          }),
        );
      }
      if (target === "TrentService.ListResourceTags") {
        return Promise.resolve(jsonAnswer({ __type: "KMSInvalidStateException" }, 400));
      }
      throw new Error(`unexpected call ${target}`);
    };
    const ops = retainedOps({
      admin: runtimeAwsCaller({
        region: REGION,
        allow: [],
        loader: () => Promise.reject(new Error("no sdk")),
      }),
      signed: signedClientOf({ credentials: () => Promise.resolve(CREDS), transport }),
      identities,
      signedKeyRemovalAt: () => ESTATE_NOW,
      sleep: () => Promise.resolve(),
      account: ESTATE_ACCOUNT,
      region: REGION,
      notice: (line) => notices.push(line),
    });
    const out = await ops.removeRetained("AWS::KMS::Key", SECRETS_KEY, REGION, ID);
    expect(out).toBe("removed");
    expect(calls).not.toContain("TrentService.ScheduleKeyDeletion");
    expect(notices.join("\n")).toContain(new Date(deletionDate).toISOString());

    const inv = { ...sampleInventory(), install_id: ID };
    const ports = uninstallPortsOf({
      admin: runtimeAwsCaller({
        region: REGION,
        allow: [],
        loader: () => Promise.reject(new Error("no sdk")),
      }),
      account: ESTATE_ACCOUNT,
      region: REGION,
      inventory: inv,
      hub: {
        outputs: { StateBucketName: `wardensec-state-${ESTATE_ACCOUNT}-${ID}` },
        parameters: { InstallId: ID },
      },
      decommissionRef: REF,
      retire: () => Promise.reject(new Error("unexpected retire")),
      credentials: () => Promise.resolve(CREDS),
      transport,
      identities,
      targets: emptyTargets(),
      window: new WindowWorld("111111111111").port(),
      now: () => ESTATE_NOW,
      sleep: () => Promise.resolve(),
    });
    const verified = await ports.verifyCompleted?.(
      {
        n: 1,
        phase: "stacks",
        action: "schedule_key_deletion",
        by: "administrator",
        target: "SecretsKey",
        kind: "AWS::KMS::Key",
        id: SECRETS_KEY,
        place: { account: ESTATE_ACCOUNT, region: REGION },
        count: 1,
        usd_month: null,
        quarantined: false,
      },
      "done",
    );
    expect(verified).toBe(true);
    expect(calls).not.toContain("TrentService.ScheduleKeyDeletion");
  });

  it("reconciles an already-absent hosted zone row on leftover resume without failing tag ownership or making AWS writes", async () => {
    const { e, world } = await afterGo({ front: true }, REGION);
    e.stacks.clear();
    const w = retainedWorld(e, { zones: [], tagged: {} });
    const names = memoryNamesIo();
    const targets = emptyTargets();
    const row: NameRow = { verb: "remove", kind: "AWS::Route53::HostedZone", name: ZONE };
    targetsJournal(names, JOURNAL, SCOPE, "stopped").approve(targets);
    stoppedApproval(names, JOURNAL, SCOPE, targets).save(new Map(), [], [], [nameProof(row)], {});
    writeNames(
      names,
      JOURNAL,
      { install: ID, account: ESTATE_ACCOUNT, region: REGION, read: "", rows: [row] },
      ESTATE_NOW,
      {
        stopped: true,
      },
    );

    const windowBefore = world.calls.length;
    const out = await run(e, world, ID, { world: w, names });
    expect(out.r.state, out.text).toBe("removed");
    expect(out.text).not.toContain("the tag index did not prove ownership");
    expect(w.writes).toEqual([]);
    expect(world.calls.slice(windowBefore)).toEqual([]);
    const after = readNames(names, JOURNAL, ID, { account: ESTATE_ACCOUNT, region: REGION, stopped: true });
    expect(after).toMatchObject({ state: "read", record: { rows: [] } });
  });

  it.each(["later row succeeds", "later row fails", "retry journal write fails"] as const)(
    "retries a deferred zone from saved names and reports remaining work (%s)",
    async (scenario) => {
      const hasPool = scenario !== "retry journal write fails";
      const poolFails = scenario === "later row fails";
      const { e, world } = await afterGo({ front: true }, REGION);
      e.stacks.clear();
      const poolId = `${REGION}_AbCdEf123`;
      const zoneArn = `arn:aws:route53:::hostedzone/${ZONE}`;
      const poolArn = `arn:aws:cognito-idp:${REGION}:${ESTATE_ACCOUNT}:userpool/${poolId}`;
      const w = retainedWorld(e, {
        zones: [ZONE],
        pools: hasPool ? [poolId] : [],
        tagged: { [ID]: hasPool ? [zoneArn, poolArn] : [zoneArn] },
      });
      const pool = w.pools.get(poolId);
      if (pool) pool.protectedOn = poolFails;
      const backing = memoryNamesIo();
      const rows: NameRow[] = [{ verb: "remove", kind: "AWS::Route53::HostedZone", name: ZONE }];
      if (hasPool) rows.push({ verb: "remove", kind: "AWS::Cognito::UserPool", name: poolId });
      const targets = emptyTargets();
      targetsJournal(backing, JOURNAL, SCOPE, "stopped").approve(targets);
      stoppedApproval(backing, JOURNAL, SCOPE, targets).save(new Map(), [], [], rows.map(nameProof), {});
      expect(writeNames(backing, JOURNAL, { ...SCOPE, read: "", rows }, ESTATE_NOW, { stopped: true })).toEqual({
        state: "written",
      });
      batchRecorder(backing, JOURNAL).recordDelegationWithdrawn?.(ID, ZONE, ESTATE_NOW - 172_800_000 + 1000, 172_800);
      const names = {
        ...backing,
        write(path: string, content: string) {
          if (scenario === "retry journal write fails" && /\/uninstall-names\.[^/]+\.tmp$/.test(path))
            throw Object.assign(new Error("no space left on device"), { code: "ENOSPC" });
          backing.write(path, content);
        },
      };

      const out = await run(e, world, ID, { world: w, names });
      if (poolFails) {
        expect(out.r).toMatchObject({ state: "stopped", left: [ZONE, poolId] });
        expect(out.text).toContain(`Still there: ${ZONE}, ${poolId}.`);
        expect(w.zones.has(ZONE)).toBe(true);
        expect(w.acts).toEqual([]);
      } else if (hasPool) {
        expect(out.r.state, out.text).toBe("removed");
        expect(w.acts).toEqual([`delete ${poolId}`, `delete ${ZONE}`]);
        const waitLine = out.text.split("\n").find((line) => line.startsWith("Waiting for DNS before removing "));
        expect(waitLine).not.toContain("stays.");
        expect(out.text.indexOf(`Waiting for DNS before removing ${ZONE}.`)).toBeGreaterThanOrEqual(0);
        expect(out.text.indexOf(`Waiting for DNS before removing ${ZONE}.`)).toBeLessThan(
          out.text.indexOf(`Starting work on retained resource ‹${poolId}›`),
        );
        expect(readNames(names, JOURNAL, ID, { ...SCOPE, stopped: true })).toMatchObject({
          state: "read",
          record: { rows: [] },
        });
      } else {
        const fault = "the retained-resource journal write failed (ENOSPC)";
        expect(w.acts).toEqual([`delete ${ZONE}`]);
        expect(out.r).toMatchObject({ state: "stopped", detail: fault, left: [], retained: [ZONE] });
        expect(out.text).toContain(`local report cleanup failed: ${fault}.`);
        expect(readPhaseReceipts(names, JOURNAL, SCOPE, "stopped").receipts).toContainEqual(
          expect.objectContaining({
            phase: "R6",
            target: "uninstall-names",
            kind: "report-error",
            outcome: fault,
          }),
        );
      }
    },
  );

  it("clears an already-pending exact KMS key row on stopped leftover resume with zero ScheduleKeyDeletion calls", async () => {
    const { e, world } = await afterGo({ front: false }, REGION);
    e.stacks.clear();
    const keyArn = `arn:aws:kms:${REGION}:${ESTATE_ACCOUNT}:key/${SECRETS_KEY}`;
    const deletionDate = ESTATE_NOW + 15 * 86_400_000;
    const calls: string[] = [];
    const w = retainedWorld(e, { tagged: {} });
    const transport: RetainedWorld["transport"] = (req) => {
      const target = req.headers["x-amz-target"] ?? "";
      calls.push(target);
      if (target === "TrentService.DescribeKey") {
        return Promise.resolve(
          jsonAnswer({
            KeyMetadata: {
              Arn: keyArn,
              KeyId: SECRETS_KEY,
              KeyState: "PendingDeletion",
              DeletionDate: deletionDate / 1000,
            },
          }),
        );
      }
      if (target === "TrentService.ListResourceTags") {
        return Promise.resolve(jsonAnswer({ __type: "KMSInvalidStateException" }, 400));
      }
      return w.transport(req);
    };
    const names = memoryNamesIo();
    const targets = emptyTargets();
    const row: NameRow = { verb: "remove", kind: "AWS::KMS::Key", name: SECRETS_KEY };
    targetsJournal(names, JOURNAL, SCOPE, "stopped").approve(targets);
    stoppedApproval(names, JOURNAL, SCOPE, targets).save(new Map(), [], [], [nameProof(row)], {});
    writeNames(
      names,
      JOURNAL,
      { install: ID, account: ESTATE_ACCOUNT, region: REGION, read: "", rows: [row] },
      ESTATE_NOW,
      {
        stopped: true,
      },
    );

    const windowBefore = world.calls.length;
    const out = await run(e, world, ID, { world: w, transport, names });
    expect(out.r.state, out.text).toBe("removed");
    expect(calls).not.toContain("TrentService.ScheduleKeyDeletion");
    expect(w.writes).toEqual([]);
    expect(world.calls.slice(windowBefore)).toEqual([]);
    const after = readNames(names, JOURNAL, ID, { account: ESTATE_ACCOUNT, region: REGION, stopped: true });
    expect(after).toMatchObject({ state: "read", record: { rows: [] } });
  });

  it("never emits empty Still there when local prune fails after verified close, and report-only retry exits 0 with zero AWS writes", async () => {
    const { e, world } = await afterGo({ front: true }, REGION);
    e.stacks.clear();
    const w = retainedWorld(e, { zones: [], tagged: {} });
    const backing = memoryNamesIo();
    let failPrune = false;
    const flakyNames = {
      ...backing,
      write(path: string, content: string) {
        if (failPrune && path.includes("uninstall-names")) {
          throw Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC" });
        }
        backing.write(path, content);
      },
    };
    const targets = emptyTargets();
    const row: NameRow = { verb: "remove", kind: "AWS::Route53::HostedZone", name: ZONE };
    targetsJournal(backing, JOURNAL, SCOPE, "stopped").approve(targets);
    stoppedApproval(backing, JOURNAL, SCOPE, targets).save(new Map(), [], [], [nameProof(row)], {});
    writeNames(
      backing,
      JOURNAL,
      { install: ID, account: ESTATE_ACCOUNT, region: REGION, read: "", rows: [row] },
      ESTATE_NOW,
      { stopped: true },
    );

    failPrune = true;
    const first = await run(e, world, ID, { world: w, names: flakyNames });
    expect(first.r.state, first.text).toBe("stopped");
    expect(first.text).toContain(
      "All approved infrastructure and close checks are verified complete; local report cleanup failed",
    );
    expect(first.text).toContain("without making AWS changes");
    expect(first.text).not.toContain("Still there: .");
    expect(first.text).not.toContain("Uninstall finished.");

    failPrune = false;
    const callsBeforeRetry = w.aws.calls.length + e.aws.calls.length;
    const writesBeforeRetry = w.writes.length;
    const windowBeforeRetry = world.calls.length;
    const retry = await run(e, world, ID, { world: w, names: flakyNames });
    expect(retry.r.state, retry.text).toBe("removed");
    expect(w.writes.length).toBe(writesBeforeRetry);
    expect(world.calls.length).toBe(windowBeforeRetry);
    expect(
      [...w.aws.calls, ...e.aws.calls]
        .slice(callsBeforeRetry)
        .filter((c) => !/^(Describe|List|Get|Head)/.test(c.action)),
    ).toEqual([]);
    const after = readNames(backing, JOURNAL, ID, { account: ESTATE_ACCOUNT, region: REGION, stopped: true });
    expect(after).toMatchObject({ state: "read", record: { rows: [] } });

    const plan = uninstallPlan({ inventory: sampleInventory(), defend: { on: false, live_items: 0 } });
    const signedPrinted: string[] = [];
    const signedRes = await uninstallCommand({
      inventory: () => Promise.resolve(sampleInventory()),
      decommission: () => Promise.resolve(true),
      defend: () => Promise.resolve({ on: false, live_items: 0 }),
      trail: () => Promise.resolve(undefined),
      newId: () => RUN_ID,
      ask: () => Promise.resolve(plan.install_id),
      print: (lines) => signedPrinted.push(...lines),
      afterRemoval: () => "the retained-resource journal write failed (ENOSPC)",
      ports: {
        run: (): Promise<StepRun> => Promise.resolve("removed"),
        writeProgress: () => Promise.resolve(),
        mail: () => Promise.resolve(true),
        tagSearch: () => Promise.resolve([]),
        now: () => ESTATE_NOW,
      },
    });
    expect(signedRes.exit).toBe(1);
    const signedText = signedPrinted.join("\n");
    expect(signedText).toContain(
      "All approved infrastructure and close checks are verified complete; local report cleanup failed",
    );
    expect(signedText).toContain("ENOSPC");
    expect(signedText).not.toContain("Uninstall finished.");
    expect(signedText).not.toContain("Still there: .");
  });

  it("writes atomic redacted phase receipts, stays compatible with prior approval receipts, and treats corrupt receipts as unknown", () => {
    const io = memoryNamesIo();
    const log = phaseReceiptLog(io, JOURNAL, {
      scope: SCOPE,
      path: "signed",
      run: RUN_ID,
      release: RELEASE,
      approval_digest: STACK_DIGEST,
      actor: `arn:aws:iam::${ESTATE_ACCOUNT}:role/Admin`,
      now: () => ESTATE_NOW,
    });

    const entry = log.append({
      phase: "R3",
      target: "wardensec-edge",
      operation_token: "tok-1",
      kind: "verified",
      outcome:
        "deleted via https://alice:s3cr3t@api.example.com/hook?X-Amz-Security-Token=IQoJb3JpZ2lu&X-Amz-Signature=deadbeef with AKIAIOSFODNN7EXAMPLE and Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
      dependency: "wardensec-hub",
      before: "CREATE_COMPLETE",
      after: "DELETE_COMPLETE",
      freeze_evidence: { revisions: ["rev-1"], before: "enabled", after: "disabled" },
      close_evidence: {
        attachments: ["Wardensec-Deploy-1"],
        markers: ["wardensec:window:admin"],
        sample_refs: ["sample-1"],
        ack_ref: "ack-1",
        verified_delete: true,
        verified_close: false,
      },
      wait_cause: "cloudformation settle",
      operator_intervention: "none",
    });

    expect(entry.v).toBe(1);
    expect(entry.run).toBe(RUN_ID);
    expect(entry.install).toBe(ID);
    expect(entry.account).toBe(ESTATE_ACCOUNT);
    expect(entry.partition).toBe("aws");
    expect(entry.region).toBe(REGION);
    expect(entry.release).toBe(RELEASE);
    expect(entry.approval_digest).toBe(STACK_DIGEST);
    expect(entry.path).toBe("signed");
    expect(entry.phase).toBe("R3");
    expect(entry.kind).toBe("verified");
    expect(entry.clock_source).toBe("monotonic");
    expect(entry.close_evidence).toEqual({
      attachments: ["Wardensec-Deploy-1"],
      markers: ["wardensec:window:admin"],
      sample_refs: ["sample-1"],
      ack_ref: "ack-1",
      verified_delete: true,
      verified_close: false,
    });
    expect(entry.outcome).not.toContain("s3cr3t");
    expect(entry.outcome).not.toContain("IQoJb3JpZ2lu");
    expect(entry.outcome).not.toContain("deadbeef");
    expect(entry.outcome).not.toContain("AKIAIOSFODNN7EXAMPLE");
    expect(entry.outcome).not.toContain("eyJhbGciOiJIUzI1NiJ9");
    expect(sanitizeReceiptText("https://user:pass@host.test/?token=abc")).toContain("[REDACTED]");

    const readBack = readPhaseReceipts(io, JOURNAL, SCOPE, "signed");
    expect(readBack).toMatchObject({ state: "read" });
    if (readBack.state === "read") expect(readBack.receipts).toHaveLength(1);

    const targets = emptyTargets();
    const inv = sampleInventory();
    const invScope = {
      install: inv.install_id,
      account: "111111111111",
      region: "us-east-1",
      partition: "aws",
    } as const;
    const a4Signed = localApproval(io, JOURNAL, invScope, targets);
    const input = { inventory: inv, defend: { on: false, live_items: 0 } };
    const plan = uninstallPlan(input);
    a4Signed.save(
      input,
      RUN_ID,
      new Map(),
      ESTATE_NOW + 3_600_000,
      { roleId: "AROAEXAMPLE1234567890", stacks: {} },
      ESTATE_NOW,
      null,
      {
        authority: `wardensec-authority-111111111111-${inv.install_id}-g01`,
        digest: removalStackDigest(stackRows(targets, invScope.region)),
        ref: REF,
        from: ESTATE_NOW - 60_000,
      },
    );
    expect(a4Signed.read()).not.toBeNull();
    expect(plan.install_id).toBeTruthy();

    const a4Stopped = stoppedApproval(io, JOURNAL, SCOPE, targets);
    a4Stopped.save(
      new Map(),
      [],
      [],
      [nameProof({ verb: "remove", kind: "AWS::Route53::HostedZone", name: ZONE })],
      {},
    );
    expect(a4Stopped.read()).not.toBeNull();

    const compat = readCompatibleRemovalReceipts(io, JOURNAL, invScope, "signed");
    expect(compat.legacyApprovalPresent).toBe(true);
    expect(compat.state).toBe("absent");
    const compatWithReceipts = readCompatibleRemovalReceipts(io, JOURNAL, SCOPE, "signed");
    expect(compatWithReceipts.state).toBe("read");

    const file = phaseReceiptsFile(JOURNAL, SCOPE.install, "signed");
    io.write(file, "{not-valid-json\n");
    const corrupt = readPhaseReceipts(io, JOURNAL, SCOPE, "signed");
    expect(corrupt.state).toBe("corrupt");
    const corruptReport = renderRemovalReport("R6", {
      path: "signed",
      corruptReceipts: true,
      command: removalCommand(),
    }).join("\n");
    expect(corruptReport).toContain("unknown state");
    expect(corruptReport).not.toContain("Uninstall finished.");
  });

  it("discloses irreversible no-genesis effect and 10-year authority retention date before stopped confirmation", async () => {
    const now = Date.parse("2026-11-30T08:00:00Z");
    const fourLines = stoppedStoragePlan(
      {
        authority: `wardensec-authority-${ESTATE_ACCOUNT}-${ID}-g01`,
        state: `wardensec-state-${ESTATE_ACCOUNT}-${ID}`,
      },
      now,
      30,
    );
    expect(fourLines).toHaveLength(4);
    expect(fourLines.join("\n")).toContain("2036-11-30T08:00:00.000Z");

    const withLedger = stoppedStoragePlan(
      {
        authority: `wardensec-authority-${ESTATE_ACCOUNT}-${ID}-g01`,
        state: `wardensec-state-${ESTATE_ACCOUNT}-${ID}`,
        ledger: { key: "11111111-2222-4333-8444-555555555555", alias: `alias/wardensec-ledger-${ID}` },
      },
      now,
      30,
    );
    expect(withLedger.join("\n")).toContain("2036-11-30T08:00:00.000Z");
    expect(withLedger.join("\n")).toContain(`alias/wardensec-ledger-${ID}`);

    const { e, world, w } = await afterGo({ front: false }, REGION);
    const hubStack = e.stacks.get(STACK_NAMES.hub);
    if (!hubStack) throw new Error("missing hub stack");
    hubStack.parameters.AuthorityGeneration = "01";
    hubStack.parameters.StateRetentionDays = "30";

    const asks: string[] = [];
    const out = await run(e, world, "cancel", { world: w, asks, now });
    expect(asks[0]).toContain("Type the install id");
    expect(out.beforeAsk).toContain("never take a first signature");
    expect(out.beforeAsk).toContain("even if removal stops halfway");
    expect(out.beforeAsk).toContain("2036-11-30T08:00:00.000Z");
    expect(out.beforeAsk).toContain(`alias/wardensec-ledger-${ID}`);
    // The whole approval screen, with the key and its alias both kept, says why they stay once: one row with both
    // names, what the key costs each month and when the locks end. The rows above it name the other kept resources.
    const rows = out.beforeAsk.split("\n");
    const alias = `alias/wardensec-ledger-${ID}`;
    const key = /^(\S+) and alias\/wardensec-ledger-/.exec(rows.find((row) => row.includes(alias)) ?? "")?.[1] ?? "";
    expect(key).toMatch(/^[0-9a-f-]{36}$/);
    const ledgerRows = rows.filter(
      (row) => row.includes(key) || row.includes(alias) || /schedule (?:the )?key(?:'s)? deletion/.test(row),
    );
    expect(ledgerRows).toEqual([
      `${key} and ${alias} will be kept: they encrypt the ledger log group that uninstall removes, and the locked buckets use S3 encryption, not this key. After removal, and after checking for other uses, an administrator can remove the alias and schedule the key's deletion; until then the key costs $1.00 a month. Left alone, both stay until the locks end (expected at 2036-11-30T08:00:00.000Z).`,
    ]);
    expect(out.beforeAsk).not.toContain(SURVIVOR_SENTENCES.ledger_key);
    // Everything else that stays keeps its own row, under the one heading.
    expect(rows.filter((row) => row === "What stays, and why:")).toHaveLength(1);
    expect(rows.some((row) => row.startsWith(`  wardensec-authority-${ESTATE_ACCOUNT}-${ID}-g01 (S3 bucket)`))).toBe(
      true,
    );
    expect(rows.some((row) => row.startsWith(`  wardensec-state-${ESTATE_ACCOUNT}-${ID} (S3 bucket)`))).toBe(true);
    expect(out.r.state).toBe("not_executed");
  });

  it("never skips any freeze or Deploy-window close call when a prior freeze receipt is pre-seeded on disk", async () => {
    const runOnce = async (preseedFreezeReceipt: boolean) => {
      const { e, world, w } = await afterGo({ front: false }, REGION);
      const names = memoryNamesIo();
      if (preseedFreezeReceipt) {
        phaseReceiptLog(names, JOURNAL, {
          scope: SCOPE,
          path: "stopped",
          run: `stopped-${ID}`,
          now: () => ESTATE_NOW - 10_000,
        }).append({
          phase: "R1",
          target: "writers",
          kind: "verified",
          outcome: "frozen",
          freeze_evidence: { revisions: ["r1"], before: "active", after: "frozen" },
        });
      }
      let stopUnsignedCalls = 0;
      const out = await run(e, world, ID, {
        world: w,
        names,
        stopUnsigned: () => {
          stopUnsignedCalls += 1;
          return Promise.resolve("stopped");
        },
      });
      return { out, stopUnsignedCalls, windowCalls: [...world.calls] };
    };

    const baseline = await runOnce(false);
    const seeded = await runOnce(true);
    expect(baseline.out.r.state, baseline.out.text).toBe("removed");
    expect(seeded.out.r.state, seeded.out.text).toBe("removed");
    expect(seeded.stopUnsignedCalls).toBe(baseline.stopUnsignedCalls);
    expect(seeded.stopUnsignedCalls).toBeGreaterThan(0);
    expect(seeded.windowCalls).toEqual(baseline.windowCalls);
    expect(seeded.windowCalls.some((c) => c.startsWith("AttachRolePolicy"))).toBe(true);
    expect(seeded.windowCalls.some((c) => c.startsWith("DetachRolePolicy"))).toBe(true);
  });
});
