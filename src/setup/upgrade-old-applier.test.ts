// `warden upgrade --to V` prepares the plan that an approver signs. The deployed applier carries the plan out, and
// only `warden base-update --to V` renews that applier. These tests run the real command, with AWS replaced, on
// installs of both hosting choices whose applier still runs the code of the earlier release.
import { describe, expect, it, vi } from "vitest";
import type { HttpRequest } from "../awslite/http.js";
import { AwsCallError } from "../install/aws-call.js";
import { ExitCode } from "../model/exit.js";
import { SdkError, sdkLoader } from "./__fixtures__/sdk.js";
import { verifiedWith } from "./__fixtures__/verified.js";
import { type SetupDeps, setupDispatch, type UpgradeGate } from "./dispatch.js";

// The release's image and files are already in the install's release bucket.
vi.mock("./a03.js", async (original) => ({
  ...(await original<typeof import("./a03.js")>()),
  readStockRow: async () => ({ id: "R0c", status: "done", summary: "stocked", evidence: [], observedAt: "" }),
}));

/** The releases in the install's release bucket besides the target, by hash. */
const stocked = vi.hoisted(() => new Map<string, unknown>());
vi.mock("../gate/release-load.js", async (original) => {
  const real = await original<typeof import("../gate/release-load.js")>();
  const verifyStocked: typeof real.verifyStocked = (store, sha, ...rest) => {
    const release = stocked.get(sha);
    return release === undefined
      ? real.verifyStocked(store, sha, ...rest)
      : Promise.resolve({ ok: true, release } as Awaited<ReturnType<typeof real.verifyStocked>>);
  };
  return { ...real, verifyStocked };
});

const ACCOUNT = "123456789012";
const REGION = "eu-central-1";
const INSTALL = "abcd2345";
const VERSION = "v1.2.0";
const BUCKET = `wardensec-release-${ACCOUNT}-${INSTALL}`;
const OLD = "a".repeat(64);
const PLAN_READY = "A03 will stock the verified deployment artifacts in the protected store.";

const bytes = Buffer.from("signed fixture bytes");
const hubTemplate = Buffer.from("Parameters: {InstallId: {Type: String}}");
const base = verifiedWith({
  "authority-kernel.js": { bytes },
  "wardensec-hub.yaml": { bytes: hubTemplate },
  "wardensec-gate.yaml": { bytes },
  "wardensec-gate.zip": { bytes },
  "wardensec-applier.zip": { bytes },
});
/** A release that this install adopted, and the code of its applier. */
const adoptedRelease = (seq: number, applier: string) => {
  const sha = String(seq).repeat(64);
  const files = { "wardensec-applier.zip": { sha256: applier } };
  stocked.set(sha, {
    ...base,
    release_sha256: sha,
    text: { ...base.text, seq },
    manifest: { ...base.manifest, files },
  });
  return sha;
};
const release = {
  verified: { ...base, text: { ...base.text, min_launcher: 3, release: VERSION } },
  read: (name: string) => (name === "wardensec-hub.yaml" ? hubTemplate : null),
};
const NEW = release.verified.manifest.files["wardensec-applier.zip"]?.sha256 as string;
const target = { release_sha256: release.verified.release_sha256, version: VERSION, seq: 2, rollback_floor: 0 };

/** Lambda's answer for the live alias of the installed gate. */
function lambda(req: HttpRequest) {
  const name = req.path.split("/")[3] ?? "";
  const answer = req.path.endsWith("/versions")
    ? { Versions: [{ FunctionName: name, Version: "3", CodeSha256: Buffer.from(OLD, "hex").toString("base64") }] }
    : {
        AliasArn: `arn:aws:lambda:${REGION}:${ACCOUNT}:function:${name}:live`,
        Name: "live",
        FunctionVersion: "3",
        RevisionId: "r1",
      };
  const headers = { "content-type": "application/json" };
  return Promise.resolve({ status: 200, headers, body: Buffer.from(JSON.stringify(answer)) });
}

/** `warden upgrade --to V`, or its preview, while the applier stack runs the archive with this digest. */
async function upgrade(
  hosting: "ecs" | "eks",
  applier: string | null,
  options: readonly string[],
  adopted: string | null = null,
  stack: { readonly status?: string; readonly hosting?: "ecs" | "eks" } = {},
) {
  const parameters: Record<string, Record<string, string>> = {
    "wardensec-base": { OrgId: "" },
    "wardensec-hub": { Release: "v1.1.0", ReleaseSha256: "1".repeat(64) },
    "wardensec-gate": { ReleaseBucket: BUCKET, GateZipKey: "stock", GateZipSha256: OLD, Hosting: hosting },
    "wardensec-applier": {
      Hosting: stack.hosting ?? hosting,
      ApplierZipSha256: applier ?? "",
      ApplierZipVersion: "v-1",
    },
  };
  const sdk = sdkLoader(
    {
      "cloudformation:DescribeStacks": ({ StackName }) => {
        if (StackName === "wardensec-applier" && applier === null) throw new SdkError("AccessDenied", 403);
        return {
          Stacks: [
            {
              StackId: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${String(StackName)}/fixture`,
              StackName,
              StackStatus: StackName === "wardensec-applier" ? (stack.status ?? "UPDATE_COMPLETE") : "UPDATE_COMPLETE",
              CreationTime: new Date(0),
              Parameters: Object.entries({ InstallId: INSTALL, ...parameters[String(StackName)] }).map(
                ([ParameterKey, ParameterValue]) => ({ ParameterKey, ParameterValue }),
              ),
              Outputs: [
                { OutputKey: "InstallId", OutputValue: INSTALL },
                { OutputKey: "ReleaseBucketName", OutputValue: BUCKET },
              ],
            },
          ],
        };
      },
      "s3:HeadObject": () => {
        throw new SdkError("NotFound", 404);
      },
      "s3:ListObjectsV2": () => ({ KeyCount: 0, IsTruncated: false }),
      "s3:GetObject": () => {
        throw new SdkError("NoSuchKey", 404);
      },
    },
    { Arn: `arn:aws:sts::${ACCOUNT}:assumed-role/Admin/setup`, Account: ACCOUNT },
  );
  const said: string[] = [];
  const asked: string[] = [];
  const gate = {
    port: {
      status: async () => ({
        mode: "post_genesis",
        running: [],
        adopted: adopted === null ? null : { release_sha256: adopted },
        adoptions: [],
        stacks: [],
        rollout: "settled",
        install_id: INSTALL,
      }),
    },
    target,
    consoleLink: () => "https://console.example.invalid/adopt",
  } as unknown as UpgradeGate;
  /** The administrator's session. The protected bucket does not hold the new release yet. */
  const reads = {
    call: async (service: string, action: string, input: unknown, schema: { parse(value: unknown): unknown }) => {
      if (service !== "cloudformation") throw new AwsCallError(service, action, "NotFound", 404);
      const { CloudFormationClient, DescribeStacksCommand } = (await sdk.loader(
        "@aws-sdk/client-cloudformation",
      )) as Record<string, new (input?: unknown) => { send(command: unknown): Promise<unknown> }>;
      if (!CloudFormationClient || !DescribeStacksCommand) throw new Error("the fake SDK has no CloudFormation");
      return schema.parse(await new CloudFormationClient({}).send(new DescribeStacksCommand(input)));
    },
  };
  const deps: SetupDeps = {
    env: { AWS_REGION: REGION },
    stdout: (line) => void said.push(line),
    stderr: (line) => void said.push(line),
    exists: () => false,
    isTTY: !options.includes("--plan"),
    now: () => Date.parse("2026-10-20T09:00:00.000Z"),
    loader: sdk.loader,
    awsTransport: lambda,
    upgradeGate: () => gate,
    releaseDir: () => ({
      release,
      bytes: { text: new Uint8Array(), json: new Uint8Array(), roots: [], indexes: [], sigs: [] },
    }),
    prompt: () => ({
      ask: (question) => {
        asked.push(question);
        return Promise.resolve("no");
      },
      close: () => undefined,
    }),
    signingCustody: vi.fn(() => ({
      aws: reads,
      account: ACCOUNT,
      region: REGION,
      installId: INSTALL,
      applierUpdate: () => ({ aws: reads, release }),
    })) as never,
  };
  const exit = await setupDispatch(["setup", "upgrade", ...options, "--to", VERSION], deps);
  return { exit, text: said.join(""), asked };
}

describe.each(["ecs", "eks"] as const)("on an %s install", (hosting) => {
  it("names the base update in the preview when the applier still runs the earlier release", async () => {
    const preview = await upgrade(hosting, OLD, ["--plan"]);
    expect(preview.exit, preview.text).toBe(ExitCode.OK);
    expect(preview.text).toContain(`base-update --to ${VERSION}`);
  });

  it("prepares no plan for a signature while the applier still runs the earlier release", async () => {
    const load = await upgrade(hosting, OLD, []);
    expect(load.text).toContain(`base-update --to ${VERSION}`);
    expect(load.text).not.toContain(PLAN_READY);
    expect(load.asked).toEqual([]);
    expect(load.exit).toBe(ExitCode.FAILED);
  });

  it("prepares no plan for a signature when the applier could not be read", async () => {
    const load = await upgrade(hosting, null, []);
    expect(load.text).toContain("DescribeStacks");
    expect(load.text).not.toContain(PLAN_READY);
    expect(load.asked).toEqual([]);
    expect(load.exit).toBe(ExitCode.FAILED);
  });

  it("only says so once the release is signed", async () => {
    const later = await upgrade(hosting, OLD, [], target.release_sha256);
    expect(later.text).toContain(`base-update --to ${VERSION}`);
    // The check of the signed deployment runs next, so the notice did not end the upgrade.
    expect(later.text.trim().split("\n").length).toBeGreaterThan(3);
  });

  // The customer goes back from a later release. Its applier carries the earlier plan out. A base update to the earlier
  // release would remove the later fixes of the applier.
  it("asks for no earlier applier on the way back to an earlier release", async () => {
    const seq = release.verified.text.seq;
    const later = adoptedRelease(seq + 1, "9".repeat(64));
    const load = await upgrade(hosting, "9".repeat(64), [], later);
    expect(load.text).not.toContain("base-update");
    expect(load.text).toContain(PLAN_READY);
    // The same applier without a verified later release is an unknown one, and the stop stays.
    stocked.clear();
    const unknown = await upgrade(hosting, "9".repeat(64), [], later);
    expect(unknown.text).toContain(`base-update --to ${VERSION}`);
    expect(unknown.exit).toBe(ExitCode.FAILED);
  });

  // The stack can already name the archive of the new release while the function still runs the old one.
  it.each([
    ["UPDATE_ROLLBACK_FAILED", "aws cloudformation continue-update-rollback --stack-name arn:aws:cloudformation"],
    ["UPDATE_IN_PROGRESS", "Wait until CloudFormation has finished"],
    ["UPDATE_ROLLBACK_IN_PROGRESS", "Wait until CloudFormation has finished"],
    ["ROLLBACK_COMPLETE", "opens the events of this stack"],
  ])("prepares no plan for a signature while the applier stack is %s, whatever code it names", async (status, step) => {
    for (const code of [NEW, OLD, "9".repeat(64)]) {
      const load = await upgrade(hosting, code, [], null, { status });
      expect(load.exit, load.text).toBe(ExitCode.FAILED);
      expect(load.text).toContain(`wardensec-applier is ${status}`);
      expect(load.text).toContain(step);
      expect(load.text).toContain(`upgrade --to ${VERSION}`);
      expect(load.text).not.toContain("base-update");
      expect(load.text).not.toContain(PLAN_READY);
      expect(load.asked).toEqual([]);
    }
    const preview = await upgrade(hosting, NEW, ["--plan"], null, { status });
    expect(preview.exit, preview.text).toBe(ExitCode.OK);
    expect(preview.text).toContain(`wardensec-applier is ${status}`);
    expect(preview.text).toContain(step);
  });

  it("moves no applier to another hosting while its stack is unsettled", async () => {
    const other = hosting === "ecs" ? "eks" : "ecs";
    const state = { status: "UPDATE_ROLLBACK_FAILED", hosting: other } as const;
    const load = await upgrade(hosting, NEW, [], null, state);
    expect(load.exit).toBe(ExitCode.FAILED);
    expect(load.text).toContain("wardensec-applier is UPDATE_ROLLBACK_FAILED");
    expect(load.asked).toEqual([]);
  });

  it("judges the code that the stack holds after a finished rollback", async () => {
    const status = "UPDATE_ROLLBACK_COMPLETE";
    const old = await upgrade(hosting, OLD, [], null, { status });
    expect(old.exit).toBe(ExitCode.FAILED);
    expect(old.text).toContain(`base-update --to ${VERSION}`);
    const current = await upgrade(hosting, NEW, [], null, { status });
    expect(current.text).not.toContain("wardensec-applier is");
    expect(current.text).toContain(PLAN_READY);
    // The applier of a verified later release still carries an earlier plan out, but only from a settled stack.
    const later = adoptedRelease(release.verified.text.seq + 1, "9".repeat(64));
    expect((await upgrade(hosting, "9".repeat(64), [], later, { status })).text).toContain(PLAN_READY);
    const failed = await upgrade(hosting, "9".repeat(64), [], later, { status: "UPDATE_ROLLBACK_FAILED" });
    expect(failed.text).toContain("wardensec-applier is UPDATE_ROLLBACK_FAILED");
    expect(failed.text).not.toContain(PLAN_READY);
    stocked.clear();
  });

  it("only says that the applier stack is unsettled once the release is signed", async () => {
    const status = "UPDATE_ROLLBACK_FAILED";
    const later = await upgrade(hosting, NEW, [], target.release_sha256, { status });
    expect(later.text).toContain(`wardensec-applier is ${status}`);
    expect(later.text.trim().split("\n").length).toBeGreaterThan(3);
  });

  it("control: goes on to the plan when the applier runs the code of the new release", async () => {
    const preview = await upgrade(hosting, NEW, ["--plan"]);
    expect(preview.exit, preview.text).toBe(ExitCode.OK);
    expect(preview.text).not.toContain("base-update");
    const load = await upgrade(hosting, NEW, []);
    expect(load.text).not.toContain("base-update");
    expect(load.text).toContain(PLAN_READY);
  });
});
