import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { AwsError } from "../awslite/http.js";
import type { PutResult } from "../awslite/s3.js";
import type { Subscription } from "../awslite/svc/sns.js";
import { bindAccountRole, type DeploymentIntent, deploymentIntentSha256 } from "../install/deployment-intent.js";
import { confirmedPagerRoutes, pagerRemoval } from "../install/pager-removal.js";
import { canonicalJson, parseTemplateStrict } from "../release/canon.js";
import type { VerifiedRelease } from "../release/verify.js";
import { Ledger } from "../testing/authority-ledger.js";
import { UNREAD_RETURNS } from "./__fixtures__/returns.js";
import { type ApplierPorts, applySignedDeployment } from "./apply.js";
import { bootstrapCloseIntent } from "./bootstrap-close.js";
import { deploymentClaim, legacyClaimBlocks } from "./claim.js";
import { outcomeBytes, outcomeKey, readOutcome, readStackOutcome } from "./outcome.js";
import { applyDeploymentRequest } from "./request.js";
import { deploymentAttempt, settledDeployment } from "./settled.js";
import { executeApprovedChangeSet } from "./stack.js";
import { readStartingState, settingMatches, startingStateSha256 } from "./starting-state.js";
import { claimBytes, submissionKey } from "./submission.js";
import { acquireWriter } from "./writer-lock.js";

const body = Buffer.from('Parameters: {GateBootstrap: {Type: String, Default: "no"}}\nResources: {}\n');
const digest = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");
const approval = "a".repeat(64);
const intent: DeploymentIntent = {
  v: 2,
  install_id: "abcd2345",
  account: "123456789012",
  region: "us-east-1",
  target: { kind: "stack", name: "wardensec-gate" },
  release_sha256: "1".repeat(64),
  template_sha256: digest(body),
  parameters: { GateBootstrap: "no" },
  code: { GateFunction: "3".repeat(64) },
  before_sha256: "4".repeat(64),
  nonce: "5".repeat(64),
};

function fixture(approved = intent) {
  const applied = vi.fn<ApplierPorts["apply"]>().mockResolvedValue("applied");
  const ports: ApplierPorts = {
    installId: intent.install_id,
    account: intent.account,
    approvedIntents: vi.fn().mockResolvedValue({
      authorityGeneration: 1,
      releaseSha256: approved.release_sha256,
      intents: new Set([deploymentIntentSha256(approved)]),
    }),
    verifiedRelease: vi.fn().mockResolvedValue({
      release_sha256: intent.release_sha256,
      text: { files: [{ name: "wardensec-gate.yaml", sha256: digest(body), bytes: body.length }] },
    } as VerifiedRelease),
    template: vi.fn().mockResolvedValue({ bytes: body, version: "template-version" }),
    verifiedCode: vi.fn().mockResolvedValue(intent.code),
    closeApproval: vi.fn((_intent, code) => Promise.resolve({ ok: false as const, code })),
    pagerRefusal: async () => null,
    claim: vi.fn<ApplierPorts["claim"]>().mockImplementation(async (_intent, _hash, apply) => {
      await apply();
      return "applied";
    }),
    apply: applied,
  };
  return { ports, applied };
}

it.each(["unprotect", "detach", "unverified", "wrong template", "other parameter", "other approval", "stale"] as const)(
  "binds an in-place Edge change to the verified installed release (%s)",
  async (scenario) => {
    const file = "wardensec-edge.yaml";
    const parameters = {
      InstallId: intent.install_id,
      Release: "v1.0.0",
      EdgeTraffic: "active",
      EdgeDeletionProtection: scenario === "detach" ? "off" : "on",
      EdgeGeneration: "1",
    };
    const bytes = Buffer.from(
      JSON.stringify({
        Parameters: Object.fromEntries(Object.keys(parameters).map((key) => [key, { Type: "String" }])),
        Resources: {},
      }),
    );
    const template_sha256 = digest(Buffer.from(canonicalJson(parseTemplateStrict(bytes))));
    const live = { stack_id: "stack", template_sha256, parameters };
    const proposed: DeploymentIntent = {
      ...intent,
      target: { kind: "stack", name: "wardensec-edge" },
      code: { SignerFunction: "c".repeat(64) },
      before_sha256: scenario === "stale" ? intent.before_sha256 : startingStateSha256(live),
      template_sha256: digest(bytes),
      parameters: {
        ...parameters,
        EdgeDeletionProtection: "off",
        EdgeTraffic: scenario === "detach" ? "pending" : "active",
        EdgeGeneration: scenario === "other parameter" ? "2" : "1",
      },
    };
    const { ports, applied } = fixture(proposed);
    const checked = await ports.verifiedRelease(proposed.release_sha256, "change");
    if (!checked || "state" in checked) throw new Error("missing verified release");
    const prior = {
      ...checked,
      release_sha256: "2".repeat(64),
      text: {
        ...checked.text,
        release: parameters.Release,
        files: [{ name: file, sha256: digest(bytes), bytes: bytes.length }],
        canon: [{ name: file, sha256: scenario === "wrong template" ? "e".repeat(64) : template_sha256 }],
      },
    };
    const verifiedCode = vi.fn(async () => proposed.code);
    const result = await applySignedDeployment(
      {
        ...ports,
        verifiedCode,
        approvedIntents: async () => ({
          releaseSha256: proposed.release_sha256,
          authorityGeneration: 1,
          intents: new Set([deploymentIntentSha256(proposed)]),
          ...(scenario === "other approval" ? {} : { releaseDeployment: true as const }),
        }),
        verifiedRelease: async () => ({
          ...checked,
          text: { ...checked.text, files: [{ name: file, sha256: "f".repeat(64), bytes: bytes.length }] },
        }),
        template: async () => ({ bytes, version: "old-version" }),
        installedEdge: async () => (scenario === "unverified" ? null : { live, release: prior }),
      },
      canon(proposed),
      approval,
    );
    if (scenario === "unprotect" || scenario === "detach") {
      expect(result).toEqual({ ok: true });
      expect(verifiedCode).toHaveBeenCalledWith(proposed, expect.anything(), prior);
      expect(applied).toHaveBeenCalledTimes(1);
    } else {
      expect(result).toEqual({ ok: false, code: "APPLIER_TEMPLATE_MISMATCH" });
      expect(applied).not.toHaveBeenCalled();
    }
  },
);

it.each(["standalone", "member", "management", "unread"] as const)(
  "checks the signed standalone role against %s before applying",
  async (role) => {
    const signed = { ...intent, account_role: "standalone" as const };
    const { ports, applied } = fixture(signed);
    const read = () => (role === "unread" ? Promise.reject(Error("Organizations unread")) : Promise.resolve(role));
    const result = await applySignedDeployment({ ...ports, accountRole: read }, canon(signed), approval);
    if (role === "standalone") expect(result).toEqual({ ok: true });
    else {
      expect(result).toEqual({
        ok: false,
        code: role === "unread" ? "APPLIER_ATTEMPT_UNSETTLED" : "APPLIER_STATE_CHANGED",
      });
      expect(applied).not.toHaveBeenCalled();
    }
  },
);

it("checks the account role again before submitting the reviewed change", async () => {
  const signed = bindAccountRole(intent, "standalone");
  const { ports } = fixture(signed);
  const submit = vi.fn();
  const accountRole = vi
    .fn<NonNullable<ApplierPorts["accountRole"]>>()
    .mockResolvedValueOnce("standalone")
    .mockResolvedValue("management");
  const result = await applySignedDeployment(
    {
      ...ports,
      accountRole,
      async apply(_intent, _template, stillApproved) {
        if (!(await stillApproved())) return "refused";
        submit();
        return "applied";
      },
    },
    canon(signed),
    approval,
  );
  expect(result.ok).toBe(false);
  expect(ports.closeApproval).toHaveBeenCalledWith(signed, "APPLIER_STATE_CHANGED");
  expect(submit).not.toHaveBeenCalled();
});

describe("authoritative deployment outcomes", () => {
  const stack = "arn:aws:cloudformation:us-east-1:123456789012:stack/wardensec-gate/fixture";
  const token = "wardensec-0123456789abcdef";
  const template = "a".repeat(64);
  const event = (resourceStatus: string, clientRequestToken = token) => ({
    stackId: stack,
    logicalResourceId: "wardensec-gate",
    resourceType: "AWS::CloudFormation::Stack",
    resourceStatus,
    clientRequestToken,
  });
  const source = (...items: ReturnType<typeof event>[]) =>
    ({
      describeStackEvents: vi.fn().mockResolvedValue({ items, next: null }),
    }) as never;
  it("requires the same CloudFormation token before turning an attempt into an applied outcome", async () => {
    const attempt = outcomeBytes(approval, intent, 7, stack, token, template);
    const record = vi.fn().mockResolvedValue(undefined);
    expect(
      await readOutcome(
        source(event("UPDATE_COMPLETE", "wardensec-1111111111111111"), event("UPDATE_IN_PROGRESS")),
        approval,
        intent,
        attempt,
        record,
      ),
    ).toBe("pending");
    expect(record).not.toHaveBeenCalled();
    expect(await readOutcome(source(event("UPDATE_COMPLETE")), approval, intent, attempt, record)).toBe("applied");
    expect(record).toHaveBeenCalledWith(outcomeBytes(approval, intent, 7, stack, token, template, "applied"));
    const proved = outcomeBytes(approval, intent, 7, stack, token, template, "applied");
    expect(
      await readOutcome(source(event("UPDATE_ROLLBACK_COMPLETE"), event("UPDATE_COMPLETE")), approval, intent, proved),
    ).toBe("rolled-back");
  });
  it("stops paging after the newest matching root event, even with older pages", async () => {
    const read = vi.fn().mockResolvedValue({ items: [event("UPDATE_COMPLETE")], next: "older" });
    expect(await readStackOutcome({ describeStackEvents: read }, stack, "wardensec-gate", token)).toBe("applied");
    expect(read).toHaveBeenCalledExactlyOnceWith(stack, null);
    read.mockReset();
    let index = 0;
    read.mockImplementation(() => {
      index += 1;
      return Promise.resolve(
        index < 24
          ? { items: [event("UPDATE_COMPLETE", "wardensec-1111111111111111")], next: String(index) }
          : { items: [event("UPDATE_COMPLETE")], next: "older" },
      );
    });
    expect(await readStackOutcome({ describeStackEvents: read }, stack, "wardensec-gate", token)).toBe("applied");
    expect(read).toHaveBeenCalledTimes(24);
  });

  it.each(["CREATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED"])(
    "rejects a matching no-change stack in %s",
    async (status) => {
      const cfn = {
        describeStacks: vi.fn().mockResolvedValue({
          items: [
            {
              stackId: stack,
              stackStatus: status,
              roleArn: "arn:aws:iam::123456789012:role/Wardensec-Deploy",
              tags: [{ key: "wardensec:install", value: intent.install_id }],
              parameters: [{ key: "GateBootstrap", value: "no" }],
            },
          ],
          next: null,
        }),
        getTemplate: vi.fn().mockResolvedValue({ templateBody: body.toString() }),
      };
      const hash = digest(Buffer.from(canonicalJson(parseTemplateStrict(body))));
      expect(
        await readOutcome(cfn as never, approval, intent, outcomeBytes(approval, intent, 7, stack, null, hash)),
      ).toBe("pending");
      expect(cfn.getTemplate).not.toHaveBeenCalled();
    },
  );

  it("refuses an old outcome under another approval or canonical intent and a generic Gate reply", async () => {
    const proved = outcomeBytes(approval, intent, 7, stack, token, template, "applied");
    const cfn = source(event("UPDATE_COMPLETE"));
    expect(await readOutcome(cfn, "b".repeat(64), intent, proved)).toBe("pending");
    expect(await readOutcome(cfn, approval, { ...intent, nonce: "6".repeat(64) }, proved)).toBe("pending");
    expect(await readOutcome(cfn, approval, intent, Buffer.from('{"ok":true}'))).toBe("pending");
  });
});

describe("the applier's signed path", () => {
  it("serializes two different approved requests with a shared-concurrency journal", async () => {
    const entries = new Map<string, Date>();
    let now = 0;
    const journal = {
      getObject(_bucket: string, key: string) {
        const lastModified = entries.get(key);
        if (lastModified === undefined)
          return Promise.reject(new AwsError("s3", "GetObject", "denied", 403, "AccessDenied", null));
        return Promise.resolve({ lastModified });
      },
      putObjectIfAbsent(_bucket: string, key: string): Promise<PutResult> {
        if (entries.has(key)) return Promise.resolve({ ok: false, reason: "exists", date: null });
        entries.set(key, new Date(now));
        return Promise.resolve({ ok: true, versionId: null, etag: null, date: null });
      },
    };
    const reserve = () => acquireWriter(journal, "journal", async () => now);
    const first = fixture();
    const secondIntent: DeploymentIntent = {
      ...intent,
      target: { kind: "stack", name: "wardensec-hub" },
      nonce: "6".repeat(64),
    };
    const second = fixture(secondIntent);
    vi.mocked(second.ports.verifiedRelease).mockResolvedValue({
      release_sha256: intent.release_sha256,
      text: { files: [{ name: "wardensec-hub.yaml", sha256: digest(body), bytes: body.length }] },
    } as VerifiedRelease);
    let started = (): void => undefined;
    let finish = (): void => undefined;
    const sending = new Promise<void>((resolve) => {
      started = resolve;
    });
    const settle = new Promise<void>((resolve) => {
      finish = resolve;
    });
    first.applied.mockImplementation(async () => {
      started();
      await settle;
      return "applied";
    });
    async function send(value: DeploymentIntent, id: string, ports: ApplierPorts) {
      const release = await reserve();
      if (release === null) return { ok: false, code: "APPLIER_BUSY" };
      try {
        return await applySignedDeployment(ports, canon(value), id);
      } finally {
        await release();
      }
    }
    const running = send(intent, approval, first.ports);
    await sending;
    await expect(send(secondIntent, "b".repeat(64), second.ports)).resolves.toEqual({
      ok: false,
      code: "APPLIER_BUSY",
    });
    expect(second.applied).not.toHaveBeenCalled();
    finish();
    await expect(running).resolves.toEqual({ ok: true });
    await expect(send(secondIntent, "b".repeat(64), second.ports)).resolves.toEqual({ ok: true });
    expect(second.applied).toHaveBeenCalledOnce();

    const abandoned = await reserve();
    expect(abandoned).not.toBeNull();
    now = 900_999;
    await expect(reserve()).resolves.toBeNull();
    now += 1;
    expect(await reserve()).not.toBeNull();
  });

  it("leaves dependent activation unclaimed until ready and confirms a lost result without a second write", async () => {
    const stageTemplate = Buffer.from("Parameters: {DefendEnabled: {Type: String}}\nResources: {}\n");
    const stageIntent: DeploymentIntent = {
      ...intent,
      target: { kind: "stack", name: "wardensec-hub" },
      template_sha256: digest(stageTemplate),
      parameters: { DefendEnabled: "yes" },
      code: {},
    };
    const { ports, applied } = fixture(stageIntent);
    const stage = {
      v: 1,
      stage: "activate",
      plan_id: approval,
      release_sha256: stageIntent.release_sha256,
      deployment_intents_sha256: approval,
      expires: "2026-11-28T00:00:00Z",
      expires_ms: Date.parse("2026-11-28T00:00:00Z"),
      preparation_sha256: approval,
      outputs: {},
    } as const;
    let claimed = false;
    const claim = vi.fn<ApplierPorts["claim"]>().mockImplementation(async (_intent, _hash, apply) => {
      if (claimed) return "replay";
      claimed = true;
      await apply();
      return "applied";
    });
    const activationReady = vi.fn().mockResolvedValue(false);
    const readActivated = vi.fn().mockResolvedValue(false);
    const work: ApplierPorts = {
      ...ports,
      claim,
      activationReady,
      readActivated,
      approvedIntents: () =>
        Promise.resolve({
          authorityGeneration: 1,
          releaseSha256: stageIntent.release_sha256,
          intents: new Set([deploymentIntentSha256(stageIntent)]),
          defendDeployment: stage,
        }),
      verifiedRelease: () =>
        Promise.resolve({
          release_sha256: stageIntent.release_sha256,
          text: {
            files: [{ name: "wardensec-hub.yaml", sha256: digest(stageTemplate), bytes: stageTemplate.length }],
          },
        } as VerifiedRelease),
      template: async () => ({ bytes: stageTemplate, version: "template-version" }),
      verifiedCode: async () => ({}),
    };
    const send = () => applySignedDeployment(work, canon(stageIntent), approval);
    await expect(send()).resolves.toEqual({ ok: false, code: "APPLIER_DEFEND_STAGE_INVALID" });
    expect(claim).not.toHaveBeenCalled();
    expect(applied).not.toHaveBeenCalled();
    activationReady.mockResolvedValue(true);
    await expect(send()).resolves.toEqual({ ok: false, code: "APPLIER_BUSY" });
    await expect(send()).resolves.toEqual({ ok: false, code: "APPLIER_REPLAY" });
    readActivated.mockResolvedValue(true);
    await expect(send()).resolves.toEqual({ ok: false, code: "APPLIER_ALREADY_APPLIED" });
    expect(applied).toHaveBeenCalledOnce();
  });

  it("refuses to reopen bootstrap on a founded install even with an approved tuple", async () => {
    const signed = { ...intent, parameters: { GateBootstrap: "yes" } };
    const { ports, applied } = fixture(signed);
    await expect(applySignedDeployment(ports, canon(signed), approval)).resolves.toEqual({
      ok: false,
      code: "APPLIER_BOOTSTRAP_CLOSED",
    });
    expect(applied).not.toHaveBeenCalled();
  });

  it.each([
    ["01", "01", true],
    ["02", "02", true],
    ["99", "99", true],
    ["01", "02", false],
    ["03", "02", false],
    ["00", "00", false],
    ["2", "2", false],
    ["002", "002", false],
    ["02\n", "02\n", false],
    ["ab", "ab", false],
  ] as const)("keeps a hub deployment on the verified generation (%s under %s)", async (requested, live, ok) => {
    const hub = Buffer.from("Parameters: {AuthorityGeneration: {Type: String}}\nResources: {}\n");
    const signed = {
      ...intent,
      target: { kind: "stack", name: "wardensec-hub" } as const,
      template_sha256: digest(hub),
      parameters: { AuthorityGeneration: requested },
    };
    const { ports, applied } = fixture(signed);
    let current: string = live;
    vi.mocked(ports.approvedIntents).mockImplementation(() =>
      Promise.resolve({
        authorityGeneration: Number(current),
        releaseSha256: signed.release_sha256,
        intents: new Set([deploymentIntentSha256(signed)]),
      }),
    );
    vi.mocked(ports.template).mockResolvedValue({ bytes: hub, version: "hub-version" });
    vi.mocked(ports.verifiedRelease).mockResolvedValue({
      release_sha256: intent.release_sha256,
      text: { files: [{ name: "wardensec-hub.yaml", sha256: digest(hub), bytes: hub.length }] },
    } as VerifiedRelease);
    applied.mockImplementation(async (_intent, _artifact, stillApproved) => {
      expect(await stillApproved()).toBe(true);
      current = current === "01" ? "02" : "01";
      expect(await stillApproved()).toBe(false);
      return "applied";
    });
    const result = await applySignedDeployment(ports, canon(signed), approval);
    expect(result.ok).toBe(ok);
    expect(applied).toHaveBeenCalledTimes(ok ? 1 : 0);
    if (!ok) expect(result).toMatchObject({ code: "APPLIER_GENERATION_UNAVAILABLE" });
  });

  it("does not grant a new generation even to a normally approved deployment", async () => {
    const signed = {
      ...intent,
      target: { kind: "stack", name: "wardensec-hub" } as const,
      parameters: { AuthorityGeneration: "02" },
    };
    const { ports, applied } = fixture(signed);
    await expect(applySignedDeployment(ports, canon(signed), approval)).resolves.toEqual({
      ok: false,
      code: "APPLIER_GENERATION_UNAVAILABLE",
    });
    expect(applied).not.toHaveBeenCalled();
  });

  it.each(["keeper approval", "release eligibility"])(
    "checks %s again after the final preparatory read",
    async (changed) => {
      const { ports, applied } = fixture();
      let valid = true;
      const actualSend = vi.fn<() => Promise<void>>().mockResolvedValue(undefined);
      const changedPort: keyof ApplierPorts = changed === "keeper approval" ? "approvedIntents" : "verifiedRelease";
      const choose = ports[changedPort] as (hash: string) => Promise<unknown>;
      const inputs: ApplierPorts = {
        ...ports,
        [changedPort]: (hash: string) => (valid ? choose(hash) : Promise.resolve(null)),
      };
      applied.mockImplementation(async (_intent, _template, stillApproved) => {
        expect(await stillApproved()).toBe(true);
        valid = false;
        await expect(executeApprovedChangeSet(actualSend, stillApproved)).rejects.toMatchObject({
          code: "ApprovalChanged",
        });
        return "refused";
      });
      await expect(applySignedDeployment(inputs, canon(intent), approval)).resolves.toMatchObject({
        ok: false,
        code: "APPLIER_ATTEMPT_UNSETTLED",
      });
      expect(actualSend).not.toHaveBeenCalled();
    },
  );

  it.each(["wardensec-hub", "wardensec-gate"])(
    "refuses the last confirmed Pager route and any unread page for %s before execution",
    async (stackName) => {
      const isGate = stackName === "wardensec-gate";
      const bytes = Buffer.from(
        `Parameters: {${isGate ? "PagerEmail: {Type: String}" : "PagerEndpoint: {Type: String}, PagerProtocol: {Type: String}"}}\nResources: {}\n`,
      );
      const firstAddress = "first@example.test";
      const nextAddress = "next@example.test";
      const before: Record<string, string> = isGate
        ? { PagerEmail: firstAddress }
        : { PagerEndpoint: firstAddress, PagerProtocol: "email" };
      const after: Record<string, string> = isGate
        ? { PagerEmail: nextAddress }
        : { PagerEndpoint: nextAddress, PagerProtocol: "email" };
      const deployment: DeploymentIntent = {
        ...intent,
        target: { kind: "stack", name: stackName },
        template_sha256: digest(bytes),
        parameters: after,
      };
      const { ports, applied } = fixture(deployment);
      const topic = `arn:aws:sns:${deployment.region}:${deployment.account}:wardensec-pager`;
      const first: Subscription = {
        topicArn: topic,
        owner: deployment.account,
        subscriptionArn: `${topic}:00000000-1111-4222-8333-444455556666`,
        protocol: "email",
        endpoint: firstAddress,
      };
      const backup = {
        ...first,
        endpoint: "backup@example.test",
        subscriptionArn: `${topic}:00000000-1111-4222-8333-444455556667`,
      };
      let secondPage: "backup" | "pending" | "error" | "loop" = "pending";
      const list = vi.fn((arn: string, token: string | null) => {
        expect(arn).toBe(topic);
        if (token === null) return Promise.resolve({ items: [first], next: "page-2" });
        expect(token).toBe("page-2");
        if (secondPage === "error") return Promise.reject(new Error("Page two unread"));
        const row = secondPage === "pending" ? { ...backup, subscriptionArn: "PendingConfirmation" } : backup;
        return Promise.resolve({ items: [row], next: secondPage === "loop" ? "page-2" : null });
      });
      const send = vi.fn<() => Promise<void>>().mockResolvedValue(undefined);
      const work: ApplierPorts = {
        ...ports,
        verifiedRelease: async () =>
          ({
            release_sha256: deployment.release_sha256,
            text: { files: [{ name: `${stackName}.yaml`, sha256: digest(bytes), bytes: bytes.length }] },
          }) as VerifiedRelease,
        template: async () => ({ bytes, version: "pinned" }),
        async pagerRefusal(candidate) {
          const outcome = await pagerRemoval(
            before,
            candidate.parameters,
            () => confirmedPagerRoutes((token) => list(topic, token), topic),
            candidate.target.name,
          );
          return outcome === "unread"
            ? "APPLIER_PAGER_ROUTE_UNREAD"
            : outcome === "last"
              ? "APPLIER_PAGER_ROUTE_REQUIRED"
              : null;
        },
      };
      const apply = () => applySignedDeployment(work, canon(deployment), approval);
      await expect(apply()).resolves.toEqual({ ok: false, code: "APPLIER_PAGER_ROUTE_REQUIRED" });
      for (const condition of ["error", "loop"] as const) {
        secondPage = condition;
        await expect(apply()).resolves.toEqual({ ok: false, code: "APPLIER_PAGER_ROUTE_UNREAD" });
      }
      expect(ports.closeApproval).toHaveBeenCalledExactlyOnceWith(deployment, "APPLIER_PAGER_ROUTE_REQUIRED");
      expect(ports.claim).not.toHaveBeenCalled();
      expect(applied).not.toHaveBeenCalled();
      secondPage = "backup";
      applied.mockImplementationOnce(async (_intent, _template, stillApproved) => {
        secondPage = "error";
        await expect(executeApprovedChangeSet(send, stillApproved)).rejects.toMatchObject({ code: "ApprovalChanged" });
        return "refused";
      });
      await expect(apply()).resolves.toEqual({ ok: false, code: "APPLIER_PAGER_ROUTE_UNREAD" });
      expect(send).not.toHaveBeenCalled();
      secondPage = "backup";
      applied.mockImplementationOnce(async (_intent, _template, stillApproved) => {
        await executeApprovedChangeSet(send, stillApproved);
        return "applied";
      });
      await expect(apply()).resolves.toEqual({ ok: true });
      expect(send).toHaveBeenCalledOnce();
    },
  );

  it("derives a bootstrap closure only from the same complete live template and parameters", () => {
    const canonHash = digest(Buffer.from(canonicalJson(parseTemplateStrict(body))));
    const scope = {
      account: intent.account,
      region: intent.region,
      installId: intent.install_id,
      releaseSha256: intent.release_sha256,
    };
    const name = "wardensec-gate.yaml";
    const artifact = {
      file: { name, sha256: digest(body), bytes: body.length },
      canon: { name, sha256: canonHash },
      version: "held",
      bytes: body,
    };
    const before = { stack_id: "gate-id", template_sha256: canonHash, parameters: { GateBootstrap: "yes" } };
    expect(bootstrapCloseIntent(scope, before, artifact)).toMatchObject({ parameters: { GateBootstrap: "no" } });
    expect(bootstrapCloseIntent(scope, { ...before, template_sha256: "a".repeat(64) }, artifact)).toBeNull();
    expect(bootstrapCloseIntent(scope, { ...before, parameters: { GateBootstrap: "no" } }, artifact)).toBeNull();
  });
  it("refuses a signed setting tuple that contains an unapproved setting or a different template", async () => {
    const { ports, applied } = fixture();
    const canonHash = digest(Buffer.from(canonicalJson(parseTemplateStrict(body))));
    const start = {
      stack_id: "arn:aws:cloudformation:us-east-1:123456789012:stack/wardensec-gate/1",
      template_sha256: canonHash,
      parameters: { GateBootstrap: "yes" },
    };
    const changes = [
      {
        stack: "gate",
        name: "GateBootstrap",
        before_sha256: digest(Buffer.from("yes")),
        after_sha256: digest(Buffer.from("no")),
        shown: "no",
        effect: "narrows",
      },
    ] as const;
    const approvedIntents = async () => ({
      authorityGeneration: 1,
      releaseSha256: intent.release_sha256,
      intents: new Set([deploymentIntentSha256(intent)]),
      settings: changes,
    });
    const wrongStartingStates: Parameters<typeof settingMatches>[0][] = [
      { ...start, parameters: { GateBootstrap: "other" } },
      { ...start, template_sha256: "0".repeat(64) },
      { ...start, parameters: { GateBootstrap: "yes", ReleaseBucket: "changed" } },
    ];
    for (const found of wrongStartingStates) {
      await expect(
        applySignedDeployment(
          {
            ...ports,
            approvedIntents,
            settingsMatch: async (requested, _template, rows) => settingMatches(found, requested, canonHash, rows),
          },
          canon(intent),
          approval,
        ),
      ).resolves.toEqual({ ok: false, code: "APPLIER_SETTING_SCOPE_MISMATCH" });
    }
    expect(applied).not.toHaveBeenCalled();
    expect(settingMatches(start, intent, canonHash, changes)).toBe(true);
  });

  it("refuses a signed setting if the live starting value changes while its change set is prepared", async () => {
    const { ports, applied } = fixture();
    const canonHash = digest(Buffer.from(canonicalJson(parseTemplateStrict(body))));
    const start = {
      stack_id: "arn:aws:cloudformation:us-east-1:123456789012:stack/wardensec-gate/1",
      template_sha256: canonHash,
      parameters: { GateBootstrap: "yes" },
    };
    const settings = [
      {
        stack: "gate",
        name: "GateBootstrap",
        before_sha256: digest(Buffer.from("yes")),
        after_sha256: digest(Buffer.from("no")),
        shown: "no",
        effect: "narrows",
      },
    ] as const;
    let live = start;
    const send = vi.fn<() => Promise<void>>().mockResolvedValue(undefined);
    applied.mockImplementation(async (_intent, _template, stillApproved) => {
      expect(await stillApproved()).toBe(true);
      live = { ...start, parameters: { GateBootstrap: "changed" } };
      await expect(executeApprovedChangeSet(send, stillApproved)).rejects.toMatchObject({ code: "ApprovalChanged" });
      return "refused";
    });
    await expect(
      applySignedDeployment(
        {
          ...ports,
          approvedIntents: async () => ({
            authorityGeneration: 1,
            releaseSha256: intent.release_sha256,
            intents: new Set([deploymentIntentSha256(intent)]),
            settings,
          }),
          settingsMatch: async (requested, _template, changes) => settingMatches(live, requested, canonHash, changes),
        },
        canon(intent),
        approval,
      ),
    ).resolves.toEqual({ ok: false, code: "APPLIER_SETTING_SCOPE_MISMATCH" });
    expect(send).not.toHaveBeenCalled();
  });

  it.each(["", "V2"])("checks the regional starting state against the home installation %s", async (suffix) => {
    const legacy = `arn:aws:iam::${intent.account}:role/Wardensec-Deploy`;
    const stack = {
      stackId: `arn:aws:cloudformation:${intent.region}:${intent.account}:stack/wardensec-gate/stack-id`,
      stackStatus: "UPDATE_COMPLETE",
      parameters: [],
      tags: [{ key: "wardensec:install", value: intent.install_id }],
      roleArn: legacy + suffix,
    };
    const cfn = {
      deployment: { installId: intent.install_id, roleArn: legacy + suffix },
      describeStacks: vi.fn().mockResolvedValue({ items: [stack], next: null }),
      getTemplate: vi.fn().mockResolvedValue({ templateBody: body.toString() }),
    };
    expect(await readStartingState(cfn, intent, intent.install_id)).toMatchObject({ stack_id: stack.stackId });
    stack.roleArn = legacy + (suffix ? "" : "V2");
    expect(await readStartingState(cfn, intent, intent.install_id)).toBeNull();
    expect(cfn.getTemplate).toHaveBeenCalledOnce();
    expect(cfn.describeStacks).toHaveBeenCalledTimes(2);
  });
  it.each(["", "V2"])(
    "reads an untagged A02 wardensec-gate stack by InstallId and ReleaseBucket (%s) and refuses mismatches",
    async (suffix) => {
      const legacy = `arn:aws:iam::${intent.account}:role/Wardensec-Deploy`;
      const roleArn = legacy + suffix;
      const releaseBucket = `wardensec-release-${intent.account}-${intent.install_id}`;
      const base = {
        stackName: "wardensec-base",
        stackId: `arn:aws:cloudformation:${intent.region}:${intent.account}:stack/wardensec-base/base-id`,
        stackStatus: "CREATE_COMPLETE",
        roleArn: null,
        outputs: [{ key: "DeployRoleArn", value: `${legacy}V2` }],
        parameters: [
          { key: "DeployJournalVersion", value: "v1" },
          { key: "InstallId", value: intent.install_id },
        ],
        tags: [],
      };
      const gate: {
        stackName?: string;
        stackId: string;
        stackStatus: string;
        parameters: { key: string; value: string }[];
        tags: { key: string; value: string }[];
        roleArn: string;
      } = {
        stackName: "wardensec-gate",
        stackId: `arn:aws:cloudformation:${intent.region}:${intent.account}:stack/wardensec-gate/stack-id`,
        stackStatus: "UPDATE_COMPLETE",
        parameters: [
          { key: "InstallId", value: intent.install_id },
          { key: "ReleaseBucket", value: releaseBucket },
        ],
        tags: [],
        roleArn,
      };
      const makeCfn = (stack: typeof gate, withDeployment = true) =>
        ({
          ...(withDeployment ? { deployment: { installId: intent.install_id, roleArn } } : {}),
          describeStacks: vi.fn(async (name: string) => ({
            items: [name === "wardensec-base" ? base : stack],
            next: null,
          })),
          getTemplate: vi.fn().mockResolvedValue({ templateBody: body.toString() }),
        }) as unknown as Parameters<typeof readStartingState>[0] & {
          getTemplate: ReturnType<typeof vi.fn>;
        };

      // Untagged A02 gate passes both with cfn.deployment and via wardensec-base lookup, and with unrelated tags.
      const direct = makeCfn(gate, true);
      expect(await readStartingState(direct, intent, intent.install_id, true)).toMatchObject({
        stack_id: gate.stackId,
        parameters: { InstallId: intent.install_id, ReleaseBucket: releaseBucket },
      });
      const viaBase = makeCfn({ ...gate, tags: [{ key: "env", value: "prod" }] }, false);
      expect(await readStartingState(viaBase, intent, intent.install_id, true)).toMatchObject({
        stack_id: gate.stackId,
      });

      // Missing/wrong InstallId or ReleaseBucket, wrong/duplicate install tag, or wrong role are refused before getTemplate.
      const refused: (typeof gate)[] = [
        { ...gate, parameters: [{ key: "InstallId", value: intent.install_id }] },
        { ...gate, parameters: [{ key: "ReleaseBucket", value: releaseBucket }] },
        {
          ...gate,
          parameters: [
            { key: "InstallId", value: "zzzzzzzz" },
            { key: "ReleaseBucket", value: releaseBucket },
          ],
        },
        {
          ...gate,
          parameters: [
            { key: "InstallId", value: intent.install_id },
            { key: "ReleaseBucket", value: `wardensec-release-${intent.account}-zzzzzzzz` },
          ],
        },
        { ...gate, tags: [{ key: "wardensec:install", value: "zzzzzzzz" }] },
        {
          ...gate,
          tags: [
            { key: "wardensec:install", value: intent.install_id },
            { key: "wardensec:install", value: intent.install_id },
          ],
        },
        {
          ...gate,
          parameters: [{ key: "InstallId", value: "zzzzzzzz" }],
          tags: [{ key: "wardensec:install", value: intent.install_id }],
        },
        {
          ...gate,
          parameters: [{ key: "ReleaseBucket", value: `wardensec-release-${intent.account}-zzzzzzzz` }],
          tags: [{ key: "wardensec:install", value: intent.install_id }],
        },
        { ...gate, stackName: "wardensec-hub" },
        { ...gate, stackName: "" },
        { ...gate, stackName: undefined },
        {
          ...gate,
          stackName: "wardensec-hub",
          tags: [{ key: "wardensec:install", value: intent.install_id }],
        },
        { ...gate, roleArn: legacy + (suffix ? "" : "V2") },
      ];
      for (const bad of refused) {
        const cfn = makeCfn(bad, true);
        expect(await readStartingState(cfn, intent, intent.install_id, true)).toBeNull();
        expect(cfn.getTemplate).not.toHaveBeenCalled();
      }

      // Non-gate stacks still require the single wardensec:install tag even with matching parameters.
      const hubIntent = { ...intent, target: { kind: "stack" as const, name: "wardensec-hub" } };
      const hub = {
        ...gate,
        stackName: "wardensec-hub",
        stackId: `arn:aws:cloudformation:${intent.region}:${intent.account}:stack/wardensec-hub/stack-id`,
      };
      const hubCfn = makeCfn(hub, true);
      expect(await readStartingState(hubCfn, hubIntent, intent.install_id, true)).toBeNull();
      expect(hubCfn.getTemplate).not.toHaveBeenCalled();
    },
  );
  it("settles and reads outcomes of an untagged A02 wardensec-gate deployment", async () => {
    const stackId = `arn:aws:cloudformation:${intent.region}:${intent.account}:stack/wardensec-gate/stack-id`;
    const token = "wardensec-0123456789abcdef";
    const gateBody = Buffer.from(
      'Parameters: {InstallId: {Type: String}, ReleaseBucket: {Type: String}, GateBootstrap: {Type: String, Default: "no"}}\nResources: {}\n',
    );
    const params = {
      InstallId: intent.install_id,
      ReleaseBucket: `wardensec-release-${intent.account}-${intent.install_id}`,
      GateBootstrap: "no",
    };
    const gateIntent: DeploymentIntent = { ...intent, template_sha256: digest(gateBody), parameters: params };
    const { ports, applied } = fixture(gateIntent);
    const canonHash = digest(Buffer.from(canonicalJson(parseTemplateStrict(gateBody))));
    const after = startingStateSha256({ stack_id: stackId, template_sha256: canonHash, parameters: params });
    const receipt = deploymentAttempt(stackId, token, after);
    const stack = {
      stackName: "wardensec-gate",
      stackId,
      roleArn: `arn:aws:iam::${intent.account}:role/Wardensec-Deploy`,
      tags: [],
      stackStatus: "UPDATE_COMPLETE",
      parameters: Object.entries(params).map(([key, value]) => ({ key, value })),
    };
    const event = {
      stackId,
      resourceType: "AWS::CloudFormation::Stack",
      resourceStatus: "UPDATE_COMPLETE",
      clientRequestToken: token,
    };
    const cfn = {
      describeStacks: vi.fn().mockResolvedValue({ items: [stack], next: null }),
      getTemplate: vi.fn().mockResolvedValue({ templateBody: gateBody.toString() }),
      describeStackEvents: vi.fn().mockResolvedValue({ items: [event], next: null }),
    };
    const work: ApplierPorts = {
      ...ports,
      verifiedRelease: vi.fn().mockResolvedValue({
        release_sha256: gateIntent.release_sha256,
        text: { files: [{ name: "wardensec-gate.yaml", sha256: digest(gateBody), bytes: gateBody.length }] },
      } as VerifiedRelease),
      template: vi.fn().mockResolvedValue({ bytes: gateBody, version: "template-version" }),
      readSettled: (candidate) => settledDeployment(cfn, candidate, receipt, canonHash),
    };
    await expect(applySignedDeployment(work, canon(gateIntent), approval)).resolves.toEqual({
      ok: false,
      code: "APPLIER_ALREADY_APPLIED",
    });
    expect(applied).not.toHaveBeenCalled();
    const noChange = outcomeBytes(approval, gateIntent, 1, stackId, null, canonHash, "no-change");
    await expect(
      readOutcome(cfn as unknown as Parameters<typeof readOutcome>[0], approval, gateIntent, noChange),
    ).resolves.toBe("already-current");
  });
  it("commits a vacant stack to its exact deployment target", async () => {
    const getTemplate = vi.fn();
    const cfn = { getTemplate, describeStacks: vi.fn().mockResolvedValue({ items: [], next: null }) };
    const before = await readStartingState(cfn, intent);
    expect(before).toEqual({
      stack_id: null,
      name: intent.target.name,
      account: intent.account,
      region: intent.region,
    });
    if (before === null) throw new Error("the stack is vacant");
    const other = await readStartingState(cfn, { ...intent, region: "us-west-2" });
    if (other === null) throw new Error("the other stack is vacant");
    expect(startingStateSha256(before)).not.toBe(startingStateSha256(other));
    expect(getTemplate).not.toHaveBeenCalled();
  });
  it("answers a lost deployment result from the original AWS event with no second execution", async () => {
    const { ports, applied } = fixture();
    const stackId = `arn:aws:cloudformation:${intent.region}:${intent.account}:stack/wardensec-gate/stack-id`;
    const token = "wardensec-0123456789abcdef";
    const canonHash = digest(Buffer.from(canonicalJson(parseTemplateStrict(body))));
    const after = startingStateSha256({ stack_id: stackId, template_sha256: canonHash, parameters: intent.parameters });
    const receipt = deploymentAttempt(stackId, token, after);
    const stack = {
      stackId,
      roleArn: `arn:aws:iam::${intent.account}:role/Wardensec-Deploy`,
      tags: [{ key: "wardensec:install", value: intent.install_id }],
      stackStatus: "UPDATE_COMPLETE",
      parameters: [{ key: "GateBootstrap", value: "no" }],
    };
    const event = {
      stackId,
      resourceType: "AWS::CloudFormation::Stack",
      resourceStatus: "UPDATE_COMPLETE",
      clientRequestToken: token,
    };
    const cfn = {
      describeStacks: vi.fn().mockResolvedValue({ items: [stack], next: null }),
      getTemplate: vi.fn().mockResolvedValue({ templateBody: body.toString() }),
      describeStackEvents: vi.fn().mockResolvedValue({ items: [event], next: null }),
    };
    const work: ApplierPorts = {
      ...ports,
      readSettled: (candidate) => settledDeployment(cfn, candidate, receipt, canonHash),
    };
    const send = () => applySignedDeployment(work, canon(intent), approval);
    await expect(send()).resolves.toEqual({ ok: false, code: "APPLIER_ALREADY_APPLIED" });
    cfn.describeStackEvents.mockResolvedValue({
      items: [{ ...event, clientRequestToken: "wardensec-1234567890abcdef" }],
      next: null,
    });
    await expect(send()).resolves.toEqual({ ok: false, code: "APPLIER_ATTEMPT_UNSETTLED" });
    cfn.describeStackEvents.mockResolvedValue({ items: [{ ...event, resourceStatus: "UPDATE_FAILED" }], next: null });
    await expect(send()).resolves.toEqual({ ok: false, code: "APPLIER_CHANGE_SET_FAILED" });
    cfn.describeStackEvents.mockResolvedValue({ items: [event], next: null });
    cfn.describeStacks.mockResolvedValue({
      items: [{ ...stack, parameters: [{ key: "GateBootstrap", value: "yes" }] }],
      next: null,
    });
    await expect(send()).resolves.toEqual({ ok: false, code: "APPLIER_ATTEMPT_UNSETTLED" });
    expect(applied).not.toHaveBeenCalled();
    expect(ports.claim).not.toHaveBeenCalled();
  });

  it("keeps a legacy claim inert after takeover and admits the next signed plan once", async () => {
    const hash = deploymentIntentSha256(intent);
    const legacy = `claims/${hash}.json`;
    const writes = new Map<string, Buffer>();
    const accepted = vi.fn(() => Promise.resolve());
    const stamp = 1_000_000;
    const listObjects = vi.fn(async () => ({
      entries: [{ key: legacy, lastModified: new Date(stamp), etag: "legacy", size: 1, storageClass: "STANDARD" }],
      truncated: false,
      nextContinuationToken: null,
      date: new Date(stamp + 2_000_000),
    }));
    const fresh = "f".repeat(64);
    const outcomeFinal = outcomeKey(fresh, hash);
    const claim = (sha: string) =>
      deploymentClaim({
        journalBucket: "journal",
        approvalFor: () => sha,
        startingStateSha256: async () => intent.before_sha256,
        recovery: {
          read: async (key) => writes.get(key) ?? null,
          legacyBlocks: (row, digest, approval) =>
            legacyClaimBlocks({ listObjects }, "journal", row, digest, approval, async () =>
              approval !== "a".repeat(64) ? stamp + 2_000_000 : stamp - 1_000,
            ),
        },
        s3: {
          putObjectIfAbsent: (_bucket, key, bytes) => {
            if (writes.has(key)) return Promise.resolve({ ok: false as const, reason: "exists" as const, date: null });
            writes.set(key, Buffer.from(bytes));
            return Promise.resolve({ ok: true as const, versionId: "1", etag: "new", date: null });
          },
        },
      });
    expect(await claim(approval)(intent, hash, accepted)).toBe("replay");
    expect(writes.size).toBe(0);
    expect(accepted).not.toHaveBeenCalled();
    expect(
      await claim(fresh)(intent, hash, async () => {
        await accepted();
        writes.set(outcomeFinal, Buffer.from("recorded"));
      }),
    ).toBe("applied");
    expect(await claim(fresh)(intent, hash, accepted)).toBe("replay");
    expect(accepted).toHaveBeenCalledTimes(1);
    expect(writes.get(submissionKey(fresh, hash))).toEqual(claimBytes(fresh, intent));
    const consumed = "e".repeat(64);
    writes.set(submissionKey(consumed, hash), claimBytes(consumed, intent, "APPLIER_PAGER_ROUTE_REQUIRED"));
    expect(await claim(consumed)(intent, hash, accepted)).toBe("replay");
    expect(writes.get(submissionKey(consumed, hash))).toEqual(
      claimBytes(consumed, intent, "APPLIER_PAGER_ROUTE_REQUIRED"),
    );
    expect(accepted).toHaveBeenCalledTimes(1);
    expect(listObjects).toHaveBeenCalledWith("journal", { prefix: legacy, maxKeys: 1, continuationToken: undefined });
  });

  it("claims a signature once in durable storage", async () => {
    const { ports, applied } = fixture();
    const claims = new Set<string>();
    const claim = deploymentClaim({
      journalBucket: "applier-journal",
      approvalFor: () => approval,
      startingStateSha256: async () => intent.before_sha256,
      s3: {
        putObjectIfAbsent(_bucket, key) {
          if (claims.has(key)) return Promise.resolve({ ok: false, reason: "exists", date: null });
          claims.add(key);
          return Promise.resolve({ ok: true, versionId: "claim", etag: null, date: null });
        },
      },
    });
    const work = { ...ports, claim };
    await expect(applySignedDeployment(work, canon(intent), approval)).resolves.toEqual({ ok: true });
    await expect(applySignedDeployment(work, canon(intent), approval)).resolves.toEqual({
      ok: false,
      code: "APPLIER_REPLAY",
    });
    expect(applied).toHaveBeenCalledTimes(1);
  });

  it("refuses an unsigned operation or any caller-supplied ledger evidence", async () => {
    const { ports } = fixture();
    const readLedger = vi.fn().mockRejectedValue(new Error("ledger unread"));
    const work = { ...ports, readLedger, returns: UNREAD_RETURNS };
    const request = { op: "apply", intent: canon(intent), approval_sha256: approval, intent_hashes: [approval] };
    for (const invalid of [
      { ...request, op: "update-stack" },
      { ...request, keeper_set: [] },
    ]) {
      await expect(applyDeploymentRequest(work, invalid)).resolves.toEqual({
        ok: false,
        code: "APPLIER_REQUEST_INVALID",
      });
    }
    expect(readLedger).not.toHaveBeenCalled();
  });

  it("refuses signed-path requests before the founding record", async () => {
    const { ports, applied } = fixture();
    const ledger = new Ledger();
    await expect(
      applyDeploymentRequest(
        {
          ...ports,
          readLedger: async () => ({ input: ledger.input(), now: ledger.now() }),
          returns: UNREAD_RETURNS,
        },
        {
          op: "apply",
          intent: canon(intent),
          approval_sha256: approval,
          intent_hashes: [deploymentIntentSha256(intent)],
        },
      ),
    ).resolves.toEqual({ ok: false, code: "APPLIER_APPROVAL_MISSING" });
    expect(applied).not.toHaveBeenCalled();
  });

  it("applies exactly the approved intent and object version", async () => {
    const { ports, applied } = fixture();
    await expect(applySignedDeployment(ports, canon(intent), approval)).resolves.toEqual({ ok: true });
    expect(applied).toHaveBeenCalledExactlyOnceWith(
      intent,
      { file: "wardensec-gate.yaml", version: "template-version", bytes: body },
      expect.any(Function),
      { releaseSha256: intent.release_sha256, intents: new Set([deploymentIntentSha256(intent)]) },
    );
  });

  it.each([
    { parameters: { GateBootstrap: "yes" } },
    { template_sha256: "6".repeat(64) },
    { code: { GateFunction: "7".repeat(64) } },
    { target: { kind: "stack", name: "wardensec-hub" } },
  ])("refuses altered approved intent fields %o before reading release bytes", async (patch) => {
    const { ports, applied } = fixture();
    await expect(applySignedDeployment(ports, canon({ ...intent, ...patch }), approval)).resolves.toEqual({
      ok: false,
      code: "APPLIER_INTENT_MISMATCH",
    });
    expect(ports.verifiedRelease).not.toHaveBeenCalled();
    expect(applied).not.toHaveBeenCalled();
  });

  it("requires an effective approval from the independent ledger reader", async () => {
    const { ports, applied } = fixture();
    await expect(
      applySignedDeployment({ ...ports, approvedIntents: async () => null }, canon(intent), approval),
    ).resolves.toEqual({ ok: false, code: "APPLIER_APPROVAL_MISSING" });
    expect(applied).not.toHaveBeenCalled();
  });

  it("requires the verified release's bytes even when the altered tuple was approved", async () => {
    const changed = { ...intent, template_sha256: "6".repeat(64) };
    const { ports, applied } = fixture(changed);
    await expect(applySignedDeployment(ports, canon(changed), approval)).resolves.toEqual({
      ok: false,
      code: "APPLIER_TEMPLATE_MISMATCH",
    });
    expect(applied).not.toHaveBeenCalled();
  });

  it("refuses a different object at the verified template's address", async () => {
    const { ports, applied } = fixture();
    await expect(
      applySignedDeployment(
        { ...ports, template: async () => ({ bytes: Buffer.from("other"), version: "template-version" }) },
        canon(intent),
        approval,
      ),
    ).resolves.toEqual({ ok: false, code: "APPLIER_TEMPLATE_MISMATCH" });
    expect(applied).not.toHaveBeenCalled();
  });

  it.each<Readonly<Record<string, string>>>([
    {},
    { GateBootstrap: "no", Extra: "x" },
    { GateBootstrap: "{{resolve:ssm:late-value}}" },
  ])("refuses a parameter map that would leave CloudFormation to supply values %o", async (parameters) => {
    const changed: DeploymentIntent = { ...intent, parameters };
    const { ports, applied } = fixture(changed);
    await expect(applySignedDeployment(ports, canon(changed), approval)).resolves.toEqual({
      ok: false,
      code: "APPLIER_PARAMETERS_INCOMPLETE",
    });
    expect(applied).not.toHaveBeenCalled();
  });

  it("rejects an approved empty LogsKeyArn before handing the intent to CloudFormation", async () => {
    const gate = parseTemplateStrict(readFileSync("infra/cloudformation/wardensec-gate.yaml")) as {
      Parameters: Record<string, import("../release/canon.js").Json>;
    };
    const spec = gate.Parameters.LogsKeyArn;
    if (!spec) throw new Error("missing gate parameter declaration");
    const bytes = Buffer.from(canonicalJson({ Parameters: { LogsKeyArn: spec } }));
    const hash = digest(bytes);
    const signed = { ...intent, template_sha256: hash, parameters: { LogsKeyArn: "" } };
    const { ports, applied } = fixture(signed);
    const release = await ports.verifiedRelease(signed.release_sha256, "change");
    if (!release || !("text" in release)) throw new Error("missing verification fixture");
    const verified = {
      ...release,
      text: { ...release.text, files: [{ name: "wardensec-gate.yaml", sha256: hash, bytes: bytes.length }] },
    } as VerifiedRelease;
    await expect(
      applySignedDeployment(
        {
          ...ports,
          verifiedRelease: async () => verified,
          template: async () => ({ bytes, version: "template-version" }),
        },
        canon(signed),
        approval,
      ),
    ).resolves.toEqual({ ok: false, code: "APPLIER_PARAMETERS_INCOMPLETE" });
    expect(applied).not.toHaveBeenCalled();
  });

  it("refuses when the independently resolved code does not match the approval", async () => {
    const { ports, applied } = fixture();
    await expect(
      applySignedDeployment(
        { ...ports, verifiedCode: async () => ({ GateFunction: "8".repeat(64) }) },
        canon(intent),
        approval,
      ),
    ).resolves.toEqual({ ok: false, code: "APPLIER_CODE_MISMATCH" });
    expect(applied).not.toHaveBeenCalled();
  });

  it.each([
    ["replay", "APPLIER_REPLAY"],
    ["state_changed", "APPLIER_STATE_CHANGED"],
  ] as const)("refuses a claim declined as %s", async (reason, code) => {
    const { ports, applied } = fixture();
    await expect(
      applySignedDeployment({ ...ports, claim: async () => reason }, canon(intent), approval),
    ).resolves.toEqual({ ok: false, code });
    expect(applied).not.toHaveBeenCalled();
  });
});

it.each([
  [null, undefined],
  [{ state: "publication_unread" }, "The release's publication record could not be read."],
] as const)("reports a release check of %j before reading the template or calling a writer", async (check, detail) => {
  const { ports } = fixture();
  const work: ApplierPorts = { ...ports, verifiedRelease: async () => check };
  await expect(applySignedDeployment(work, canon(intent), approval)).resolves.toEqual({
    ok: false,
    code: "APPLIER_RELEASE_UNVERIFIED",
    ...(detail === undefined ? {} : { detail }),
  });
  expect(ports.template).not.toHaveBeenCalled();
  expect(ports.claim).not.toHaveBeenCalled();
  expect(ports.apply).not.toHaveBeenCalled();
});
