import { describe, expect, it, vi } from "vitest";
import { fold } from "../authority/kernel/fold.js";
import { readDefendDeployment } from "../authority/kernel/kinds/defend-deployment.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { observedDefend } from "../console/defend-deployment.js";
import {
  type DeploymentIntent,
  deploymentIntentSetSha256,
  deploymentIntentSha256,
} from "../install/deployment-intent.js";
import { ACCOUNT, DAY, iso, keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { defendTestLicense } from "../testing/license-keys.js";
import { deploymentApproval } from "./approval.js";
import {
  claimDefendActivation,
  defendPreparationBytes,
  defendPreparationKey,
  defendStageTarget,
  exactDefendStackEvent,
  permitsDefendStackTransition,
  predictedDefendArns,
  verifyDefendActivation,
} from "./defend-stage.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

const scope = { account: ACCOUNT, region: "eu-west-1", install_id: "abcdefgh" };
const release = "a".repeat(64);
const plan = "b".repeat(64);
const stackId = `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/wardensec-defend/01234567-0000-0000-0000-000000000001`;
const outputs = {
  DefendVpcId: "vpc-00000000000000001",
  DefendEip: "203.0.113.1",
  DefendStsVpce: "vpce-00000000000000001",
  DefendS3Vpce: "vpce-00000000000000003",
  DefendStsVpceDns: "vpce-00000000000000001.sts.eu-west-1.vpce.amazonaws.com",
  VerifierSecurityGroupId: "sg-00000000000000001",
};
const prepare: DeploymentIntent = {
  ...scope,
  v: 2,
  target: { kind: "stack", name: "wardensec-defend" },
  release_sha256: release,
  template_sha256: "c".repeat(64),
  before_sha256: "d".repeat(64),
  nonce: "e".repeat(64),
  parameters: { DeploymentStage: "prepare" },
  code: {},
};
const activate: DeploymentIntent = {
  ...prepare,
  parameters: { DeploymentStage: "active" },
  code: { VerifierFunction: "f".repeat(64) },
};

function authority() {
  const ledger = new Ledger(ACCOUNT, scope.install_id);
  const key = newKey(keeperId(1));
  ledger.genesis([key], undefined, { license: defendTestLicense(ACCOUNT, ledger.t - DAY) });
  const expires = Math.trunc((ledger.t + 7 * DAY) / 1000) * 1000;
  const choice = {
    classes: ["identity"],
    scope: { accounts: [ACCOUNT], clusters: [] },
    hold: [{ account_id: ACCOUNT, mode: "account" }],
    release_keyset_sha256: "b".repeat(64),
    settings: {},
  };
  const prepareHashes = [deploymentIntentSha256(prepare)];
  const activateHashes = [deploymentIntentSha256(activate)];
  const base = { v: 1, plan_id: plan, release_sha256: release, expires: iso(expires) } as const;
  const first = ledger.put(
    "defend.enable",
    key.keeper,
    {
      ...choice,
      defend_deployment: {
        ...base,
        stage: "prepare",
        deployment_intents_sha256: deploymentIntentSetSha256(prepareHashes),
      },
    },
    { key },
  );
  ledger.wait(3 * DAY + 10 * 60_000);
  const input = () =>
    ledger.input({
      trust: { models: [], release: { release_sha256: release, kernel_sha256: "b".repeat(64) } },
    });
  const second = (adjust: Record<string, Json> = {}) => {
    const record = ledger.put(
      "defend.enable",
      key.keeper,
      {
        ...choice,
        defend_deployment: {
          ...base,
          stage: "activate",
          preparation_sha256: first.body_sha256,
          outputs,
          deployment_intents_sha256: deploymentIntentSetSha256(activateHashes),
          ...adjust,
        },
      },
      { key },
    );
    ledger.wait(3 * DAY + 10 * 60_000);
    return record;
  };
  return { ledger, key, first, second, input, expires, prepareHashes, activateHashes };
}

describe("the signed two-stage Defend deployment", () => {
  it("admits only the exact prepared tuple and leaves the kernel's Defend state off", () => {
    const f = authority();
    const state = fold(f.input(), f.ledger.now());
    expect(state.defend?.on ?? null).toBeNull();
    expect(state.refused).not.toContainEqual(expect.objectContaining({ body_sha256: f.first.body_sha256 }));
    expect(state.decisions).toContainEqual(
      expect.objectContaining({ body_sha256: f.first.body_sha256, status: "applied" }),
    );
    const approved = deploymentApproval(f.input(), f.ledger.now(), f.first.body_sha256, f.prepareHashes, prepare);
    expect(approved?.defendDeployment?.stage).toBe("prepare");
    if (!approved?.defendDeployment) throw new Error("missing first approval");
    expect(defendStageTarget(prepare, approved.defendDeployment)).toBe(true);
    expect(defendStageTarget(activate, approved.defendDeployment)).toBe(false);
    expect(
      defendStageTarget({ ...prepare, target: { kind: "stack", name: "wardensec-hub" } }, approved.defendDeployment),
    ).toBe(false);
    const absent = { stack_id: null, name: "wardensec-defend", account: ACCOUNT, region: scope.region } as const;
    expect(permitsDefendStackTransition(absent, activate, undefined)).toBe(false);
    expect(permitsDefendStackTransition(absent, prepare, approved.defendDeployment)).toBe(true);
  });

  it.each([
    ["another plan", { plan_id: "0".repeat(64) }],
    ["another first approval", { preparation_sha256: "1".repeat(64) }],
    ["a different expiry", { expires: iso(authority().expires - 60_000) }],
  ] as const)("refuses activation with %s", (_label, adjust) => {
    const f = authority();
    const signed = f.second(adjust);
    expect(deploymentApproval(f.input(), f.ledger.now(), signed.body_sha256, f.activateHashes, activate)).toBeNull();
  });

  it("refuses when the later trusted bound reaches the first approval's expiry", () => {
    const f = authority();
    const signed = f.second();
    const input = f.input();
    expect(
      deploymentApproval(input, f.ledger.now(), signed.body_sha256, f.activateHashes, activate)?.defendDeployment
        ?.stage,
    ).toBe("activate");
    expect(
      deploymentApproval(
        input,
        { early: f.expires - 60_000, late: f.expires },
        signed.body_sha256,
        f.activateHashes,
        activate,
      ),
    ).toBeNull();
  });

  it("requires the applier's own preparation receipt, exact outputs and exact named roles", async () => {
    const f = authority();
    const approval = f.second();
    const stage = readDefendDeployment(approval.body.defend_deployment);
    if (stage?.stage !== "activate") throw new Error("missing approved activation");
    const rows = (o: Readonly<Record<string, string>>) => Object.entries(o).map(([key, value]) => ({ key, value }));
    const live = {
      stackId,
      stackStatus: "CREATE_COMPLETE",
      parameters: rows({ InstallId: scope.install_id, DeploymentStage: "prepare" }),
      outputs: rows(outputs),
    };
    const receipt = vi.fn().mockResolvedValue(null);
    const check = (stack = live, requireActive = false) =>
      verifyDefendActivation({ live: stack, scope, stage, requireActive, receipt });
    await expect(check()).resolves.toBe(false);
    receipt.mockResolvedValue(defendPreparationBytes(scope, stage.plan_id, stackId, outputs));
    await expect(check()).resolves.toBe(true);
    const event = {
      stackId,
      logicalResourceId: "wardensec-defend",
      resourceType: "AWS::CloudFormation::Stack",
      clientRequestToken: "held",
      resourceStatus: "UPDATE_IN_PROGRESS",
    };
    const moving = { ...live, stackStatus: event.resourceStatus };
    const describeStackEvents = vi.fn().mockResolvedValue({ items: [event], next: null });
    const update = { stackId, token: "held", cfn: { describeStackEvents } };
    const verify = (stack = moving, requireActive = false) =>
      verifyDefendActivation({ live: stack, scope, stage, requireActive, receipt, update });
    await expect(check(moving)).resolves.toBe(false);
    await expect(verify()).resolves.toBe(true);
    await expect(verify({ ...moving, outputs: [] })).resolves.toBe(true);
    describeStackEvents.mockResolvedValueOnce({
      items: [{ ...event, resourceStatus: "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS" }, event],
      next: null,
    });
    await expect(verify({ ...moving, stackStatus: "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS" })).resolves.toBe(true);
    await expect(verify(moving, true)).resolves.toBe(false);
    await expect(verify({ ...moving, outputs: rows({ ...outputs, DefendEip: "203.0.113.2" }) })).resolves.toBe(false);
    await expect(verify({ ...moving, stackId: `${stackId}2` })).resolves.toBe(false);
    await expect(verify({ ...moving, parameters: rows({ InstallId: "other" }) })).resolves.toBe(false);
    for (const stackStatus of ["UPDATE_ROLLBACK_IN_PROGRESS", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_FAILED"]) {
      await expect(verify({ ...moving, stackStatus })).resolves.toBe(false);
    }
    for (const latest of [
      { ...event, clientRequestToken: "other" },
      { ...event, resourceStatus: "UPDATE_FAILED" },
      { ...event, stackId: `${stackId}2` },
    ]) {
      describeStackEvents.mockResolvedValueOnce({ items: [latest, event], next: null });
      await expect(verify()).resolves.toBe(false);
    }
    receipt.mockResolvedValueOnce(null);
    await expect(verify()).resolves.toBe(false);
    await expect(check()).resolves.toBe(true);
    expect(receipt).toHaveBeenLastCalledWith(defendPreparationKey(f.first.body_sha256));
    const { DefendS3Vpce: _gateway, ...legacy } = outputs;
    const historical = readDefendDeployment(authority().second({ outputs: legacy }).body.defend_deployment);
    expect(historical?.stage).toBe("activate");
    await expect(check({ ...live, outputs: rows(legacy) })).resolves.toBe(false);
    if (historical?.stage === "activate") {
      await expect(
        verifyDefendActivation({ live, scope, stage: historical, requireActive: false, receipt }),
      ).resolves.toBe(false);
    }
    for (const changed of ["invalid", outputs.DefendStsVpce, "vpce-00000000000000006"])
      await expect(check({ ...live, outputs: rows({ ...outputs, DefendS3Vpce: changed }) })).resolves.toBe(false);
    await expect(check({ ...live, outputs: rows({ ...outputs, DefendEip: "203.0.113.2" }) })).resolves.toBe(false);
    await expect(check({ ...live, stackId: stackId.replace(/1$/, "2") })).resolves.toBe(false);
    await expect(
      check({ ...live, parameters: rows({ InstallId: "bbcccccc", DeploymentStage: "prepare" }) }),
    ).resolves.toBe(false);
    const reference = defendPreparationBytes(scope, stage.plan_id, stackId, outputs);
    const changed = JSON.parse(reference.toString()) as Record<string, Json>;
    receipt.mockResolvedValue(Buffer.from(JSON.stringify({ ...changed, generation: 2 })));
    await expect(check()).resolves.toBe(false);
    receipt.mockResolvedValue(reference);
    await expect(check(live, true)).resolves.toBe(false);
    const held = { ...live, parameters: rows({ InstallId: scope.install_id, DeploymentStage: "active" }) };
    await expect(check({ ...held, outputs: rows({ ...outputs, ...predictedDefendArns(scope) }) }, true)).resolves.toBe(
      true,
    );
    await expect(
      check(
        {
          ...held,
          outputs: rows({
            ...outputs,
            ...predictedDefendArns(scope),
            VerifierRoleArn: "arn:aws:iam::000000000000:role/other",
          }),
        },
        true,
      ),
    ).resolves.toBe(false);
  });

  it("refuses dependent tuples with altered allocated values or a different verifier account or Region", () => {
    const stage = readDefendDeployment(authority().second().body.defend_deployment);
    if (stage?.stage !== "activate") throw new Error("missing approved activation");
    const member: DeploymentIntent = {
      ...activate,
      target: { kind: "stack", name: "wardensec-member-defend" },
      parameters: {
        DefendEnabled: "yes",
        HubAccountId: scope.account,
        HubRegion: scope.region,
        DefendEip: outputs.DefendEip,
        DefendStsVpce: outputs.DefendStsVpce,
        DefendS3Vpce: outputs.DefendS3Vpce,
      },
    };
    expect(defendStageTarget(member, stage)).toBe(true);
    for (const [key, value] of [
      ["HubAccountId", "123456789012"],
      ["HubRegion", "us-west-1"],
      ["DefendEip", ""],
      ["DefendStsVpce", "vpce-00000000000000002"],
      ["DefendS3Vpce", "vpce-00000000000000004"],
    ] as const) {
      expect(defendStageTarget({ ...member, parameters: { ...member.parameters, [key]: value } }, stage), key).toBe(
        false,
      );
    }
    const cluster: DeploymentIntent = {
      ...activate,
      target: { kind: "stack", name: "wardensec-cluster" },
      parameters: { DefendEnabled: "yes", VerifierSecurityGroupId: outputs.VerifierSecurityGroupId },
    };
    expect(defendStageTarget(cluster, stage)).toBe(true);
    expect(
      defendStageTarget(
        { ...cluster, parameters: { ...cluster.parameters, VerifierSecurityGroupId: "sg-00000000000000002" } },
        stage,
      ),
    ).toBe(false);
  });

  it("retires the preparation after activation and an effective signed disable", async () => {
    const f = authority();
    const activation = f.second();
    expect(fold(f.input(), f.ledger.now()).defend.on?.by).toBe(activation.body_sha256);
    expect(f.ledger.now().late).toBeLessThan(f.expires);
    expect(deploymentApproval(f.input(), f.ledger.now(), f.first.body_sha256, f.prepareHashes, prepare)).toBeNull();
    const off = f.ledger.put("defend.disable", f.key.keeper, {}, { key: f.key });
    f.ledger.wait(2 * DAY);
    const state = fold(f.input(), f.ledger.now());
    expect(state.defend.off_by).toBe(off.body_sha256);
    const now = f.ledger.now().early;
    const verify = vi.fn().mockResolvedValue("settled");
    const view = await observedDefend(
      state,
      { stacks: "absent", record: off.body_sha256, at_ms: now, since_ms: null },
      vi.fn(),
      now,
      verify,
    );
    expect(view.kind).toBe("absent");
    expect(verify).not.toHaveBeenCalled();
  });

  it("reports verified preparation and offers a fresh review after its preparation window closes", async () => {
    const f = authority();
    const state = fold(f.input(), f.ledger.now());
    const heartbeat = vi.fn();
    const verify = vi.fn().mockResolvedValue("settled");
    const visible = await observedDefend(state, null, heartbeat, f.expires - 1, verify);
    expect(visible.words).toContain("The Defend network is prepared and Defend is off.");
    expect(visible.next).toEqual(["defend", "on"]);
    const expired = await observedDefend(state, null, heartbeat, f.expires, verify);
    expect(expired.words).toContain("Review a fresh plan");
    expect(expired.next).toEqual(["defend", "on"]);
    expect(expired.words).not.toContain("uninstall");
    expect(verify).toHaveBeenLastCalledWith(expect.any(String), false);
    verify.mockRejectedValue(new Error("preparation evidence unread"));
    const unread = await observedDefend(state, null, heartbeat, f.expires, verify);
    expect(unread).toMatchObject({
      kind: "verifying",
      words:
        "Could not verify Defend deployment now. If the deployment evidence is permanently lost, an administrator can choose signed removal in the console.",
    });
    expect(heartbeat).not.toHaveBeenCalled();
  });

  it("reads only the exact completed preparation after a lost reply", () => {
    const event = {
      stackId,
      resourceStatus: "CREATE_COMPLETE",
      resourceType: "AWS::CloudFormation::Stack",
      logicalResourceId: "wardensec-defend",
      clientRequestToken: "held-token",
    };
    expect(exactDefendStackEvent(stackId, "wardensec-defend", "held-token", [event], true)).toBe(true);
    expect(exactDefendStackEvent(stackId, "wardensec-defend", "different-token", [event], true)).toBe(false);
    expect(exactDefendStackEvent(stackId.replace(/1$/, "2"), "wardensec-defend", "held-token", [event], true)).toBe(
      false,
    );
    expect(
      exactDefendStackEvent(
        stackId,
        "wardensec-defend",
        "held-token",
        [{ ...event, resourceStatus: "CREATE_IN_PROGRESS" }],
        true,
      ),
    ).toBe(false);
  });

  it("keeps preparation networking fixed when activation selects its code", () => {
    const f = authority();
    const second = f.second();
    const stage = readDefendDeployment(second.body.defend_deployment);
    if (stage?.stage !== "activate") throw new Error("missing stage two");
    const before = {
      stack_id: stackId,
      template_sha256: prepare.template_sha256,
      parameters: { DeploymentStage: "prepare", EnclaveCidr: "10.255.1.0/24" },
    };
    const held = { ...activate, parameters: { ...activate.parameters, EnclaveCidr: "10.255.1.0/24" } };
    expect(permitsDefendStackTransition(before, held, stage)).toBe(true);
    expect(permitsDefendStackTransition(before, held, undefined)).toBe(false);
    expect(
      permitsDefendStackTransition(
        before,
        {
          ...held,
          parameters: { ...held.parameters, EnclaveCidr: "10.255.2.0/24" },
        },
        stage,
      ),
    ).toBe(false);
  });

  it("lets only one approval consume stage one while admitting its other exact target tuples", async () => {
    const objects = new Map<string, Buffer>();
    const journal = {
      put(key: string, bytes: Buffer) {
        if (!objects.has(key)) objects.set(key, bytes);
        return Promise.resolve();
      },
      get: (key: string) => Promise.resolve(objects.get(key) ?? null),
    };
    const previous = "a".repeat(64);
    const first = "b".repeat(64);
    await expect(claimDefendActivation(previous, first, journal)).resolves.toBe(true);
    await expect(claimDefendActivation(previous, "c".repeat(64), journal)).resolves.toBe(false);
    await expect(claimDefendActivation(previous, first, journal)).resolves.toBe(true);
  });
});
