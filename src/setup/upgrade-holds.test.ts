import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { AwsError } from "../awslite/http.js";
import { gateMode } from "../gate/genesis.js";
import { AwsCallError } from "../install/aws-call.js";
import { deploymentReviewKey, loadDeploymentReview } from "../install/deployment-review.js";
import { releaseCommand } from "../release/command.js";
import type { VerifiedRelease } from "../release/verify.js";
import { verifiedWith } from "./__fixtures__/verified.js";
import { reviewUpgradeDeployments } from "./deployment-review.js";
import { moveInstallImageGate, publishWithCause } from "./dispatch.js";
import { headUpgradePort } from "./gate-client.js";
import { type MoveIo, type ReleaseRef, runMove, type UpgradePort, type UpgradeStatus } from "./upgrade.js";
import { statusHold } from "./upgrade-holds.js";

// The stocked release and its stored gate archive, as the reads that verify them would find them.
vi.mock("./a03.js", async (original) => ({
  ...(await original<typeof import("./a03.js")>()),
  readStockRow: async () => ({ id: "R0c", status: "done", summary: "stocked", evidence: [], observedAt: "" }),
}));
vi.mock("./gate-transition.js", async (original) => ({
  ...(await original<typeof import("./gate-transition.js")>()),
  readGateZipPin: async (_aws: unknown, _bucket: string, _account: string, file: { sha256: string }) => ({
    GateZipKey: "stock",
    GateZipSha256: file.sha256,
    GateZipVersion: "v-2",
  }),
}));

const INSTALL = "abcd2345";
const VERSION = "v0.1.0-alpha.4";
const h = (c: string) => c.repeat(64);
const said = (over: Partial<UpgradeStatus>): UpgradeStatus => ({
  mode: "post_genesis",
  running: [],
  adopted: null,
  adoptions: [],
  stacks: [],
  rollout: "settled",
  install_id: INSTALL,
  ...over,
});
const hold = (status: UpgradeStatus) => {
  const lines: string[] = [];
  const exit = statusHold(status, INSTALL, VERSION, (l) => void lines.push(...l));
  return { exit, text: lines.join("\n") };
};
const RETRY = `Could not verify deployment now. Check Install › Health and Runs › Ledger for read failures before retrying. Run ${releaseCommand("upgrade", undefined, [], VERSION)} again.`;

describe("a degraded install service's reason, in plain words", () => {
  const listed = (genesis: { hash: string; authority_bucket: string } | null) => ({ read: true as const, genesis });
  const bucket = "wardensec-authority-123456789012-abcd2345-g01";
  // Every reason the install service gives, from the function that gives it.
  const reasons = {
    unread: [
      gateMode({ genesisHash: "", authorityBucket: "" }, null, { read: false }),
      gateMode({ genesisHash: "", authorityBucket: bucket }, { read: false }),
      gateMode({ genesisHash: h("a"), authorityBucket: bucket }, { read: false }),
    ],
    settings: [
      gateMode({ genesisHash: "not-a-hash", authorityBucket: bucket }, null),
      gateMode({ genesisHash: "", authorityBucket: "Not_A_Bucket" }, null),
      gateMode({ genesisHash: "", authorityBucket: "" }, null, listed({ hash: h("a"), authority_bucket: bucket })),
      gateMode({ genesisHash: "", authorityBucket: bucket }, listed({ hash: h("a"), authority_bucket: `${bucket}x` })),
      gateMode({ genesisHash: h("a"), authorityBucket: "" }, null),
    ],
    ledger: [
      gateMode({ genesisHash: "", authorityBucket: bucket }, { read: false, refusal: "bad signature" }),
      gateMode({ genesisHash: h("a"), authorityBucket: bucket }, listed(null)),
      gateMode({ genesisHash: h("a"), authorityBucket: bucket }, listed({ hash: h("b"), authority_bucket: bucket })),
    ],
  };
  const causes = (list: readonly ReturnType<typeof gateMode>[]) =>
    list.map((m) => (m.mode === "degraded" ? m.detail : `not degraded: ${m.mode}`));

  it("keeps the retry only while the ledger could not be listed, or no reason was given", () => {
    for (const cause of [...causes(reasons.unread), undefined]) {
      expect(hold(said({ mode: "degraded", ...(cause === undefined ? {} : { degraded_cause: cause }) }))).toEqual({
        exit: 2,
        text: RETRY,
      });
    }
  });

  it("names a changed setting and the administrator's way back, with no retry", () => {
    for (const cause of causes(reasons.settings)) {
      const { exit, text } = hold(said({ mode: "degraded", degraded_cause: cause }));
      expect(exit, cause).toBe(1);
      expect(text, cause).toMatch(/^UPGRADE_SERVICE_SETTINGS: the install service refuses every change because its /);
      expect(text, cause).toContain("AWS CloudTrail and restores the values it replaced");
      expect(text, cause).not.toMatch(/again|GENESIS|AUTHORITY_BUCKET|genesis/);
    }
  });

  it("calls a changed ledger a security event, with no retry", () => {
    for (const cause of [...causes(reasons.ledger), "a reason this setup does not know"]) {
      const { exit, text } = hold(said({ mode: "degraded", degraded_cause: cause }));
      expect(exit, cause).toBe(1);
      expect(text, cause).toMatch(/^UPGRADE_LEDGER_CHANGED: the install service refuses every change because /);
      expect(text, cause).toContain("Treat it as a security event");
      expect(text, cause).not.toMatch(/again|GENESIS|AUTHORITY_BUCKET|genesis/);
    }
  });

  it("reads the reason from the service's refusal of a read, never from a status alone", async () => {
    const asked: unknown[] = [];
    const port = headUpgradePort((request) => {
      asked.push(request);
      return Promise.resolve(
        request.op === "status"
          ? {
              ok: true,
              op: "status",
              mode: "degraded",
              genesis_hash: null,
              install_id: INSTALL,
              adopted: null,
              previous_adopted: null,
            }
          : {
              ok: false,
              op: "runtime",
              refusals: [{ code: "GATE_FOLD_DEGRADED", detail: "AUTHORITY_BUCKET is not a bucket name" }],
            },
      );
    });
    expect(await port.status()).toMatchObject({
      mode: "degraded",
      degraded_cause: "AUTHORITY_BUCKET is not a bucket name",
    });
    expect(asked).toEqual([{ op: "status" }, { op: "runtime" }]);
  });
});

// A release without the protected deployment reaches the second status read, after the stocked release and the
// stored gate archive are verified, where approvers' adoption is what is waited for.
describe("the status read before the gate stack moves", () => {
  async function reach(
    status: UpgradeStatus,
    migration?: (planOnly: boolean) => Promise<boolean>,
    assertReadback?: () => void,
    stocking?: Parameters<typeof moveInstallImageGate>[9],
    zipVersion = "v-2",
    signed = migration !== undefined,
  ) {
    const bytes = Buffer.from("signed fixture bytes");
    const hub = Buffer.from("Resources: {}\n");
    const base = verifiedWith({
      "wardensec-gate.zip": { bytes },
      "wardensec-gate.yaml": { bytes },
      "wardensec-hub.yaml": { bytes: hub },
    });
    const verified = { ...base, text: { ...base.text, release: VERSION } };
    const zip = verified.text.files.find((f) => f.name === "wardensec-gate.zip")?.sha256 ?? "";
    const target: ReleaseRef = { release_sha256: verified.release_sha256, version: VERSION, seq: 2, rollback_floor: 0 };
    const bucket = `wardensec-release-123456789012-${INSTALL}`;
    const params = {
      InstallId: INSTALL,
      ReleaseBucket: bucket,
      GateZipKey: "stock",
      GateZipSha256: zip,
      GateZipVersion: zipVersion,
      Hosting: migration ? "ecs" : "eks",
    };
    const reads = {
      call: (_s: string, _a: string, input: { StackName: string }, schema: { parse: (v: unknown) => unknown }) =>
        Promise.resolve(
          schema.parse({
            Stacks: [
              {
                StackId: `arn:aws:cloudformation:eu-central-1:123456789012:stack/${input.StackName}/fixture`,
                StackName: input.StackName,
                StackStatus: "UPDATE_COMPLETE",
                CreationTime: new Date(0),
                Parameters: Object.entries(params).map(([ParameterKey, ParameterValue]) => ({
                  ParameterKey,
                  ParameterValue,
                })),
              },
            ],
          }),
        ),
    } as unknown as Parameters<typeof moveInstallImageGate>[1];
    const out: string[] = [];
    const exit = await moveInstallImageGate(
      {} as never,
      reads,
      async () => ({ kind: "proven" }),
      {
        release: { verified, read: (name) => (name === "wardensec-hub.yaml" ? hub : null) },
        bytes: { text: new Uint8Array(), json: new Uint8Array(), roots: [], indexes: [], sigs: [] },
      },
      { bucket, installId: INSTALL, release: VERSION, region: "eu-central-1", owner: "123456789012" },
      {
        port: {
          status: async () => (signed ? { ...status, adopted: target } : status),
          readback: () => {
            assertReadback?.();
            return Promise.resolve(false);
          },
        } as never,
        target,
        consoleLink: () => "https://console.example.invalid/adopt",
      },
      {
        out: (l) => void out.push(...l),
        approve: (_card, id) => {
          const intent = {
            action: "stage",
            release: verified.release_sha256,
            account: "123456789012",
            install: INSTALL,
            bucket,
            region: "eu-central-1",
            protected: true,
          };
          expect(id).toBe(createHash("sha256").update(canon(intent)).digest("hex").slice(0, 8));
          return Promise.resolve(stocking !== undefined);
        },
        consoleLink: () => "",
        now: () => 0,
        sleep: async () => undefined,
      },
      !migration && stocking === undefined,
      () => undefined,
      stocking ??
        (migration
          ? {
              present: async () => true,
              publish: async () => ({ ok: true }),
              offerIndex: async () => ({ ok: true }),
              migrateApplier: migration,
            }
          : undefined),
    );
    return { exit, text: out.join("\n") };
  }

  it("identifies the gate stack parameter for an installed ZIP with no version", async () => {
    const result = await reach(said({}), undefined, undefined, undefined, "");
    expect(result.exit).toBe(1);
    expect(result.text).toContain("GateZipVersion parameter on wardensec-gate");
  });

  it("migrates a legacy ECS applier before checking deployment readback", async () => {
    let configured = "eks";
    const result = await reach(
      said({}),
      (planOnly) => {
        expect(planOnly).toBe(false);
        configured = "ecs";
        return Promise.resolve(true);
      },
      () => expect(configured).toBe("ecs"),
    );
    expect(configured).toBe("ecs");
    expect(result.text).toContain("Could not verify deployment now");
  });

  it("stops for an address AWS has dropped before it stages the release", async () => {
    const line = "ALERTS_UNCONFIRMED: AWS does not hold this notice address as confirmed: ops@example.com.";
    const held = {
      present: async () => false,
      publish: () => expect.unreachable(),
      offerIndex: () => expect.unreachable(),
      addressStop: async () => line,
    };
    const r = await reach(said({}), undefined, undefined, held);
    expect(r.exit).toBe(1);
    expect(r.text.trim().endsWith(line)).toBe(true);
  });

  it("does not ask about the addresses again once approvers have signed", async () => {
    const addressStop = vi.fn(async () => "never shown");
    const offerIndex = async () => ({ ok: true as const });
    const held = { present: async () => true, publish: () => expect.unreachable(), offerIndex, addressStop };
    await reach(said({}), undefined, undefined, held, "v-2", true);
    expect(addressStop).not.toHaveBeenCalled();
  });

  it("still waits for approvers' adoption past the first signature", async () => {
    const r = await reach(said({}));
    expect(r.exit).toBe(1);
    expect(r.text).toContain(`GATE_NEEDS_ADOPTION: approvers have not adopted ${VERSION} yet.`);
  });

  it("refuses an install before its first signature with the way out, and no wait for adoption", async () => {
    const r = await reach(said({ mode: "pre_genesis" }));
    expect(r).toEqual({
      exit: 1,
      text: `UPGRADE_BEFORE_FIRST_SIGNATURE: finish the first signature in the console on the installed release before upgrading. Run \`warden status\` to find the console.`,
    });
  });

  it("names a changed setting, and keeps the retry for an unread status, instead of waiting for adoption", async () => {
    const settings = await reach(said({ mode: "degraded", degraded_cause: "AUTHORITY_BUCKET is not a bucket name" }));
    expect(settings.exit).toBe(1);
    expect(settings.text).toMatch(/^UPGRADE_SERVICE_SETTINGS: /);
    expect(await reach(said({ mode: "degraded" }))).toEqual({ exit: 2, text: RETRY });
  });

  // The stocking step's stop names its cause, in setup's words and AWS's code: never one sentence for every cause.
  it.each([
    "the approved administrator session (/session/approved-setup) is missing",
    "s3:PutObject (AccessDenied)",
    "signing wardensec-gate.zip stopped: the hub's signing profile name is not usable",
  ])("says %s", async (cause) => {
    const asked: string[] = [];
    const r = await reach(said({}), undefined, undefined, {
      present: async () => false,
      publish: (repair) => {
        asked.push(repair === undefined ? "stock" : "repair");
        return Promise.resolve({ ok: false, cause });
      },
      offerIndex: () => expect.unreachable(),
    });
    expect(asked).toEqual(["stock"]);
    expect(r.exit).toBe(1);
    expect(r.text).toContain(
      `A03 could not stock verified deployment artifacts with the approved administrator session: ${cause}.`,
    );
  });
});

// The protected release's deployment artifacts are stocked by the administrator's own session. When that stops, the
// person reads why, in setup's words and AWS's code: never one sentence for every cause.
describe("the stocking step's stop names its cause", () => {
  it("names a missing approved session without trying to stock", async () => {
    const run = vi.fn(async () => ({ ok: true as const }));
    expect(await publishWithCause(null, run)()).toEqual({
      ok: false,
      cause: "the approved administrator session (/session/approved-setup) is missing",
    });
    expect(run).not.toHaveBeenCalled();
  });

  it.each([
    [new AwsCallError("s3", "PutObject", "AccessDenied", 403), "s3:PutObject (AccessDenied)"],
    [
      new AwsCallError("signer", "StartSigningJob", "ThrottlingException", 400),
      "signer:StartSigningJob (ThrottlingException)",
    ],
    [Object.assign(new Error("stock/abc checksum"), { code: "RELEASE_OBJECT_TAMPERED" }), "RELEASE_OBJECT_TAMPERED"],
    [new TypeError("secret-value-AKIAEXAMPLE in a message"), "an unexpected TypeError"],
    [Object.assign(new Error("msg"), { name: "bad name with AKIAEXAMPLE" }), "an unexpected failure"],
  ])("names a thrown %s by its call and code, never its message", async (error, cause) => {
    const got = await publishWithCause({}, () => Promise.reject(error))();
    expect(got).toEqual({ ok: false, cause });
    expect(JSON.stringify(got)).not.toContain("AKIA");
  });
});

describe("trust preservation and founded GateBootstrap transition on upgrade", () => {
  const r1: ReleaseRef = { release_sha256: h("1"), version: "v0.1.0-alpha.4", seq: 1, rollback_floor: 0 };
  const r2: ReleaseRef = { release_sha256: h("2"), version: "v0.1.0-alpha.5", seq: 2, rollback_floor: 0 };

  function makeIo(): MoveIo & { lines: string[]; approve: ReturnType<typeof vi.fn> } {
    const lines: string[] = [];
    let now = 10_000;
    const approve = vi.fn(async () => true);
    return {
      lines,
      approve,
      out: (l) => void lines.push(...l),
      consoleLink: (r) => `https://console.example.invalid/adopt/${r.release_sha256}`,
      now: () => now,
      sleep: (ms: number) => {
        now += ms;
        return Promise.resolve();
      },
    };
  }

  it.each([
    ["empty running list", []],
    ["missing scanner workload", [{ component: "console" as const, release: r1 }]],
  ])("refuses upgrade planning fail-closed when running release is unknown (%s)", async (_label, running) => {
    const planStack = vi.fn<UpgradePort["planStack"]>(async () => ({ ok: false, refusals: [] }));
    const planKube = vi.fn<UpgradePort["planKube"]>(async () => ({ ok: false, refusals: [] }));
    const applyStack = vi.fn<UpgradePort["applyStack"]>(async () => ({ ok: true }));
    const applyKube = vi.fn<UpgradePort["applyKube"]>(async () => ({ ok: true }));
    const port: UpgradePort = {
      status: async () =>
        said({
          mode: "post_genesis",
          running,
          adopted: r2,
          adoptions: [{ release_sha256: r2.release_sha256, lane: "effective", earliest_effective_ms: null }],
          stacks: ["hub"],
          rollout: "settled",
        }),
      planStack,
      planKube,
      applyStack,
      applyKube,
      readback: async () => true,
    };
    const io = makeIo();
    const out = await runMove(port, io, { move: "upgrade", target: r2, planOnly: false });
    expect(out.outcome).toBe("refused");
    expect(out.issues[0]?.code).toBe("UPGRADE_RUNNING_UNVERIFIED");
    expect(planStack).not.toHaveBeenCalled();
    expect(planKube).not.toHaveBeenCalled();
    expect(applyStack).not.toHaveBeenCalled();
    expect(applyKube).not.toHaveBeenCalled();
    expect(io.approve).not.toHaveBeenCalled();
  });

  it("refuses upgrade planning fail-closed when pre-review gate status fails with permanent denial or exhausted 503", async () => {
    for (const err of [
      new AwsError("lambda", "Invoke", "denied", 403, "AccessDeniedException", null),
      new AwsError("lambda", "Invoke", "server", 503, "ServiceUnavailable", null),
    ]) {
      const planKube = vi.fn<UpgradePort["planKube"]>(async () => ({ ok: false, refusals: [] }));
      const applyKube = vi.fn<UpgradePort["applyKube"]>(async () => ({ ok: true }));
      const port: UpgradePort = {
        status: () => Promise.reject(err),
        planStack: async () => ({ ok: false, refusals: [] }),
        planKube,
        applyStack: async () => ({ ok: true }),
        applyKube,
        readback: async () => true,
      };
      const io = makeIo();
      const out = await runMove(port, io, { move: "upgrade", target: r2, planOnly: false });
      expect(out.outcome).toBe("refused");
      expect(out.issues[0]?.code).toBe("GATE_FOLD_DEGRADED");
      expect(planKube).not.toHaveBeenCalled();
      expect(applyKube).not.toHaveBeenCalled();
    }
  });

  it("recovers from a single transient 503 on status and still enforces the pre_genesis hold", async () => {
    const bytes = Buffer.from("signed fixture bytes");
    const base = verifiedWith({
      "wardensec-gate.zip": { bytes },
      "wardensec-gate.yaml": { bytes },
      "wardensec-hub.yaml": { bytes },
    });
    const verified = { ...base, text: { ...base.text, release: VERSION } };
    const zip = verified.text.files.find((f) => f.name === "wardensec-gate.zip")?.sha256 ?? "";
    const target: ReleaseRef = { release_sha256: verified.release_sha256, version: VERSION, seq: 2, rollback_floor: 0 };
    const bucket = `wardensec-release-123456789012-${INSTALL}`;
    const reads = {
      call: (_s: string, _a: string, input: { StackName: string }, schema: { parse: (v: unknown) => unknown }) =>
        Promise.resolve(
          schema.parse({
            Stacks: [
              {
                StackId: `arn:aws:cloudformation:eu-central-1:123456789012:stack/${input.StackName}/fixture`,
                StackName: input.StackName,
                StackStatus: "UPDATE_COMPLETE",
                CreationTime: new Date(0),
                Parameters: Object.entries({
                  InstallId: INSTALL,
                  ReleaseBucket: bucket,
                  GateZipKey: "stock",
                  GateZipSha256: zip,
                  GateZipVersion: "v-2",
                  Hosting: "eks",
                  GateBootstrap: "yes",
                }).map(([ParameterKey, ParameterValue]) => ({ ParameterKey, ParameterValue })),
              },
            ],
          }),
        ),
    } as unknown as Parameters<typeof moveInstallImageGate>[1];
    let calls = 0;
    const io = makeIo();
    const exit = await moveInstallImageGate(
      {} as never,
      reads,
      async () => ({ kind: "proven" }),
      {
        release: { verified, read: () => null },
        bytes: { text: new Uint8Array(), json: new Uint8Array(), roots: [], indexes: [], sigs: [] },
      },
      { bucket, installId: INSTALL, release: VERSION, region: "eu-central-1", owner: "123456789012" },
      {
        port: {
          status: () => {
            calls += 1;
            if (calls === 1) {
              return Promise.reject(new AwsError("lambda", "Invoke", "server", 503, "ServiceUnavailable", null));
            }
            return Promise.resolve(said({ mode: "pre_genesis" }));
          },
        } as never,
        target,
        consoleLink: () => "https://console.example.invalid/adopt",
      },
      io,
      true,
      () => undefined,
    );
    expect(calls).toBe(2);
    expect(exit).toBe(1);
    expect(io.lines.join("\n")).toContain("UPGRADE_BEFORE_FIRST_SIGNATURE:");
    expect(io.lines.join("\n")).toContain("warden status");
  });

  it.each(["yes", "no"] as const)(
    "transitions a founded install with GateBootstrap=%s cleanly to GateBootstrap=no on upgrade",
    async (liveBootstrap) => {
      const holdLines: string[] = [];
      expect(
        statusHold(
          said({ mode: "post_genesis", install_id: INSTALL }),
          INSTALL,
          "v0.1.0-alpha.5",
          (l) => void holdLines.push(...l),
        ),
      ).toBeNull();
      expect(holdLines).toEqual([]);

      const raw = Buffer.from(
        "Parameters:\n  InstallId: {Type: String}\n  GateBootstrap: {Type: String}\n  GateZipKey: {Type: String}\n  GateZipVersion: {Type: String}\n  GateZipSha256: {Type: String}\nResources:\n  GateFunction: {Type: AWS::Lambda::Function}\n",
      );
      const sha = (buf: Uint8Array) => createHash("sha256").update(buf).digest("hex");
      const zipSha = h("e");
      const rel = {
        release_sha256: h("f"),
        text: {
          release: "v0.1.0-alpha.5",
          seq: 25,
          files: [
            { name: "wardensec-gate.yaml", bytes: raw.byteLength, sha256: sha(raw) },
            { name: "wardensec-gate.zip", sha256: zipSha },
          ],
        },
      } as unknown as VerifiedRelease;
      const review = await reviewUpgradeDeployments({
        account: "123456789012",
        region: "eu-central-1",
        installId: INSTALL,
        release: rel,
        template: () => raw,
        signing: {},
        codeVersion: () => Promise.resolve("next-zip-version"),
        current: ({ target, region, account }) =>
          Promise.resolve(
            target.name === "wardensec-gate"
              ? {
                  stack_id: `arn:aws:cloudformation:${region}:${account}:stack/wardensec-gate/id`,
                  template_sha256: h("b"),
                  parameters: {
                    InstallId: INSTALL,
                    GateBootstrap: liveBootstrap,
                    GateZipKey: "stock",
                    GateZipVersion: "prev-zip-version",
                    GateZipSha256: h("d"),
                  },
                }
              : { stack_id: null, name: target.name, account, region },
          ),
      });
      expect(review).not.toBeNull();
      if (!review) return;
      expect(review.intents).toMatchObject([
        {
          target: { kind: "stack", name: "wardensec-gate" },
          parameters: {
            InstallId: INSTALL,
            GateBootstrap: "no",
            GateZipKey: "stock",
            GateZipVersion: "next-zip-version",
            GateZipSha256: zipSha,
          },
          code: { GateFunction: zipSha },
        },
      ]);
      const key = deploymentReviewKey(review, 1);
      await expect(
        loadDeploymentReview(
          { list: () => Promise.resolve([key]), get: () => Promise.resolve(Buffer.from(canon(review.intents))) },
          rel.release_sha256,
          review.commitment,
        ),
      ).resolves.toEqual(review);
    },
  );
});
