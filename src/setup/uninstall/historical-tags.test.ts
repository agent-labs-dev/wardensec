import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import { readProgress } from "../../footprint/uninstall-progress.js";
import { uninstallEstate } from "../../install/__fixtures__/uninstall-estate.js";
import { expectUninstallWrites, signedUninstallScope } from "../../install/__fixtures__/uninstall-writes.js";
import { runtimeAwsCaller } from "../../install/aws-call.js";
import { readOnlyAws } from "../../install/checks/types.js";
import { callerWindowPort } from "../../install/deploy-window-caller.js";
import { signedClientOf } from "../../install/retained.js";
import { tagState } from "../../install/tag-states.js";
import { UNINSTALL_ACTIONS, uninstallPortsOf } from "../../install/uninstall-ports.js";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import { memoryNamesIo, withdrawnZoneJournal } from "../__fixtures__/retained-estate.js";
import { SdkError, sdkLoader } from "../__fixtures__/sdk.js";
import { setupAws } from "../aws.js";
import { setupDispatch } from "../dispatch.js";
import { setupFootprint } from "../footprint.js";
import { uninstallEntry } from "../uninstall-entry.js";
import { HISTORICAL_TAGS, LATER_OBSERVATION, ORIGINAL_OBSERVATION } from "./__fixtures__/installed-tags.js";

const HUB_ACCOUNT = "111111111111";
const REGION = "us-east-1";
const CREDS = { accessKeyId: "ASIAEXAMPLE", secretAccessKey: "example-secret", sessionToken: "t" };

async function run(e: ReturnType<typeof uninstallEstate>, files = new Map<string, { text: string; mode: number }>()) {
  const printed: string[] = [];
  // Each wait moves the clock, so a wait that never ends runs out of time as it would on AWS.
  let clock = e.clock();
  e.clock = () => clock;
  const callsStart = e.calls.length;
  const writesStart = e.otherWrites.length;
  let approved = false;
  const tagCounts: number[] = [];
  const r = await uninstallEntry({
    aws: setupAws({ region: REGION, loader: e.loader }),
    readOnly: readOnlyAws({ region: REGION, loader: e.loader }),
    loader: e.loader,
    transport: async (request) => {
      const response = await e.transport(request);
      if (request.headers["x-amz-target"]?.endsWith(".GetResources")) {
        const body = JSON.parse(Buffer.from(response.body).toString());
        if (Array.isArray(body.ResourceTagMappingList)) tagCounts.push(body.ResourceTagMappingList.length);
      }
      return response;
    },
    region: REGION,
    account: HUB_ACCOUNT,
    partition: "aws",
    caller: `arn:aws:sts::${HUB_ACCOUNT}:assumed-role/Admin/you`,
    ask: () => {
      approved = true;
      return Promise.resolve(e.inventory.install_id);
    },
    print: (lines) => void printed.push(...lines),
    now: () => clock,
    sleep: (ms: number) => {
      clock += ms;
      return Promise.resolve();
    },
    fold: e.fold,
    journalDir: "/journal",
    namesIo: withdrawnZoneJournal(memoryNamesIo(files)),
  });
  expectUninstallWrites([...e.calls.slice(callsStart), ...e.otherWrites.slice(writesStart)], approved, (write) =>
    signedUninstallScope(e, write),
  );
  const last = e.progress.at(-1);
  const progress = last === undefined ? null : readProgress(JSON.parse(last.slice(last.indexOf("\n") + 1)));
  return { r, printed, progress, tagCounts };
}

function estate(setting: string | { mode: string } = "gone", legacyAppliedChart = false) {
  const modeOf = () => (typeof setting === "string" ? setting : setting.mode);
  const absent = (code: string) => {
    throw new SdkError(modeOf() === "denied" ? "AccessDenied" : code, 400);
  };
  const tags = [...HISTORICAL_TAGS];
  const e = uninstallEstate({
    legacyAppliedChart,
    historicalTags: tags,
    historicalReads: {
      "ec2:DescribeVpcEndpoints": (i) => {
        if (modeOf() === "transport") throw new Error("connection closed");
        if (modeOf() === "malformed") return {};
        if (modeOf() === "page") return { VpcEndpoints: [], NextToken: "more" };
        if (modeOf() === "wrong-notfound") return absent("InvalidVolume.NotFound");
        if (modeOf() === "mismatch")
          return { VpcEndpoints: [{ VpcEndpointId: "vpce-fffffffffffffffff", State: "deleted" }] };
        if (modeOf() === "active")
          return { VpcEndpoints: [{ VpcEndpointId: (i.VpcEndpointIds as string[])[0], State: "available" }] };
        return absent("InvalidVpcEndpointId.NotFound");
      },
      "ec2:DescribeVolumes": () => absent("InvalidVolume.NotFound"),
      "ec2:DescribeNetworkInterfaces": () => absent("InvalidNetworkInterfaceID.NotFound"),
      "ec2:DescribeInstances": (i) => ({
        Reservations: [
          {
            Instances: [
              {
                InstanceId: (i.InstanceIds as string[])[0],
                State: { Name: modeOf() === "running" ? "running" : "terminated" },
              },
            ],
          },
        ],
      }),
      "signer:GetSigningProfile": () => ({
        arn: HISTORICAL_TAGS.at(-1),
        status: modeOf() === "signer-active" ? "Active" : "Canceled",
      }),
    },
  });
  const ledger = e.inventory.rows.find((r) => r.kind === "AWS::KMS::Key" && r.uninstall === "retained_ledger");
  if (!ledger) throw new Error("fixture has no retained ledger key");
  tags.push(`arn:aws:kms:us-east-1:111111111111:key/${ledger.id}`);
  return e;
}

describe("final signed removal with historical tag rows", () => {
  it("completes signed uninstall for an earlier apply-only chart with no create receipts", async () => {
    const e = estate("gone", true);
    const { r, printed, progress } = await run(e);
    expect(r, printed.join("\n")).toEqual({ exit: 0, code: null });
    expect(progress?.state).toBe("done");
    expect(printed).toContain("Uninstall finished.");
  });

  it("reports stale tags separately and completes only after direct service proof", async () => {
    expect(ORIGINAL_OBSERVATION).toEqual({ left: 26, stray: 22 });
    expect(LATER_OBSERVATION.total).toBe(27);
    expect(HISTORICAL_TAGS).toHaveLength(22);
    const e = estate();
    const files = new Map<string, { text: string; mode: number }>();
    const { r, printed, progress, tagCounts } = await run(e, files);
    expect(r, printed.join("\n")).toEqual({ exit: 0, code: null });
    expect(tagCounts).toContain(LATER_OBSERVATION.total);
    expect(progress?.state).toBe("done");
    // The ledger key and three buckets are kept; the terminated instance, the canceled signing profile and the secrets
    // key the uninstall scheduled are AWS's records; the endpoints, volumes, interface and pool are gone.
    expect(progress?.proof).toEqual({ left: 7, stray: 0 });
    expect(printed).toContain("20 stale tag entries confirmed absent by direct reads.");
    expect(printed).toContain("Uninstall finished.");
    expect(printed).toContain("What stays, and why:");
    expect(e.manifest()).not.toBeNull();
    const approval = JSON.parse(files.get(`/journal/${e.inventory.install_id}/uninstall-approval`)?.text ?? "null");
    const admin = runtimeAwsCaller({ region: REGION, allow: UNINSTALL_ACTIONS, loader: e.loader });
    const sleep = async () => undefined;
    const ports = uninstallPortsOf({
      admin,
      window: callerWindowPort({ aws: admin, account: HUB_ACCOUNT, partition: "aws", now: e.clock, sleep }),
      retire: () => Promise.reject(new Error("read-only proof must never retire")),
      credentials: async () => ({ accessKeyId: "ASIAEXAMPLE", secretAccessKey: "example-secret", sessionToken: "t" }),
      transport: e.transport,
      account: HUB_ACCOUNT,
      region: REGION,
      inventory: e.inventory,
      hub: { outputs: {}, parameters: {} },
      decommissionRef: null,
      identities: new Map(approval.identities),
      now: e.clock,
      sleep,
    });
    const lines: string[] = [];
    expect(
      await setupFootprint({
        read: async () => e.inventory,
        tagSearch: ports.tagSearch,
        view: "after_uninstall",
        stdout: (s) => lines.push(s),
      }),
    ).toBe(0);
    expect(lines.join("")).toContain(
      "After uninstall: 7 left; 0 of them should not be there; 3 are AWS's records of deleted resources.",
    );
    expect(
      lines
        .join("")
        .split("\n")
        .filter((line) => line.startsWith("STALE ")),
    ).toHaveLength(20);
    expect(e.calls.some((c) => c.action === "GetSigningProfile")).toBe(true);
  });
  it.each([
    "active",
    "running",
    "signer-active",
    "mismatch",
    "malformed",
    "page",
    "wrong-notfound",
    "denied",
    "transport",
  ])("refuses completion on %s", async (mode) => {
    const { r, printed, progress } = await run(estate(mode));
    expect(r.exit).toBe(1);
    // Read as standing, it should not be there. Not read, it is neither that nor gone.
    if (/active|running/.test(mode)) {
      expect(progress?.state).toBe("proof_failed");
      expect(progress?.proof?.stray).toBeGreaterThan(0);
    } else expect(progress).toMatchObject({ state: "proof_not_read", proof: null });
    expect(printed).not.toContain("Uninstall finished.");
  });
  it("resumes the failed proof with the immutable approval, targets, names and deadline", async () => {
    const setting = { mode: "active" };
    const e = estate(setting);
    const files = new Map<string, { text: string; mode: number }>();
    expect((await run(e, files)).r.exit).toBe(1);
    const pins = [...files].filter(([name]) => /uninstall-(approval|targets|names)$/.test(name));
    expect(pins).toHaveLength(3);
    const manifest = e.manifest();
    const deletes = [...e.deletes];
    setting.mode = "gone";
    const result = await run(e, files);
    expect(result.r, result.printed.join("\n")).toEqual({ exit: 0, code: null });
    expect(e.manifest()).toBe(manifest);
    expect(e.deletes).toEqual(deletes);
    for (const [name, content] of pins) expect(files.get(name)).toEqual(content);
    expect(result.progress?.state).toBe("done");
    expect(result.progress?.proof).toEqual({ left: 7, stray: 0 });
    expect(result.printed).toContain("Uninstall finished.");
  });
  it("refuses an expired saved approval without more removal writes", async () => {
    const e = estate("active");
    const files = new Map<string, { text: string; mode: number }>();
    expect((await run(e, files)).r.exit).toBe(1);
    const writes = [...e.deletes];
    const approval = JSON.parse(files.get(`/journal/${e.inventory.install_id}/uninstall-approval`)?.text ?? "null");
    e.clock = () => approval.until_ms + 1;
    expect((await run(e, files)).r.exit).toBe(1);
    expect(e.deletes).toEqual(writes);
  });
  it.each(["denied", "transport", "malformed", "wrong-notfound"])(
    "fails closed for every historical service on %s",
    async (failure) => {
      const reads = [
        [HISTORICAL_TAGS[0], "ec2", "DescribeVpcEndpoints"],
        [HISTORICAL_TAGS[16], "ec2", "DescribeVolumes"],
        [HISTORICAL_TAGS[18], "ec2", "DescribeNetworkInterfaces"],
        [HISTORICAL_TAGS[19], "ec2", "DescribeInstances"],
        [HISTORICAL_TAGS[20], "cognito-idp", "DescribeUserPool"],
        [HISTORICAL_TAGS[21], "signer", "GetSigningProfile"],
      ] as const;
      for (const [arn, service, action] of reads) {
        const sdk = sdkLoader({
          [`${service}:${action}`]: () => {
            if (failure === "denied") throw new SdkError("AccessDenied", 403);
            if (failure === "transport") throw new Error("connection closed");
            if (failure === "wrong-notfound") throw new SdkError("OtherResource.NotFound", 400);
            return {};
          },
        });
        const admin = runtimeAwsCaller({
          region: REGION,
          allow: UNINSTALL_ACTIONS,
          loader: sdk.loader,
          sleep: () => Promise.resolve(),
        });
        const readers = { admin, signed: signedClientOf({ credentials: async () => CREDS }), now: Date.now };
        const state = await tagState(readers, arn ?? "", { account: HUB_ACCOUNT, region: REGION, partition: "aws" });
        expect(state.is, `${service}:${action}`).toBe("unread");
      }
    },
  );
  it("dispatches standalone readback after state deletion using the saved approval", async () => {
    const setting = { mode: "gone" };
    const e = estate(setting);
    const files = new Map<string, { text: string; mode: number }>();
    expect((await run(e, files)).r.exit).toBe(0);
    const dir = makeTempDir("footprint-");
    try {
      for (const [path, file] of files) {
        const target = join(dir, path.slice("/journal/".length));
        mkdirSync(dirname(target), { recursive: true });
        writeFileSync(target, file.text, { mode: file.mode });
      }
      const output: string[] = [];
      const errors: string[] = [];
      let tagFailure = false;
      const call = () =>
        setupDispatch(["setup", "footprint", "--after-uninstall"], {
          env: { AWS_REGION: REGION, WARDEN_JOURNAL_DIR: dir },
          stdout: (s) => output.push(s),
          stderr: (s) => errors.push(s),
          isTTY: false,
          exists: () => false,
          loader: e.loader,
          awsTransport: (request) => {
            if (tagFailure && request.headers["x-amz-target"]?.endsWith(".GetResources"))
              throw new Error("unavailable");
            return e.transport(request);
          },
          now: e.clock,
        });
      const writes = [...e.otherWrites];
      const callsStart = e.calls.length;
      expect(await call(), output.join("")).toBe(0);
      expect(output.join("")).toContain(
        "After uninstall: 7 left; 0 of them should not be there; 3 are AWS's records of deleted resources.",
      );
      expect(output.join("")).toContain(`Searching for install ${e.inventory.install_id} in account ${HUB_ACCOUNT}`);
      expect(output.join("")).toContain("Kubernetes objects");
      expect(e.otherWrites).toEqual(writes);
      expect(e.calls.slice(callsStart).every((c) => /^(Get|List|Describe)/.test(c.action))).toBe(true);
      expect(e.calls.slice(callsStart).some((c) => c.action === "GetObject")).toBe(false);
      for (const mode of ["active", "denied", "transport", "malformed", "mismatch"]) {
        setting.mode = mode;
        output.length = 0;
        expect(await call()).toBe(1);
        // What stands should not be there; what could not be read is said to be unchecked, never a result.
        expect(output.join("")).toContain(mode === "active" ? "SHOULD-NOT" : "UNCHECKED");
        expect(output.join("")).not.toContain(mode === "active" ? "UNCHECKED" : "SHOULD-NOT");
      }
      setting.mode = "gone";
      tagFailure = true;
      output.length = 0;
      expect(await call()).toBe(1);
      expect(errors.join("")).toContain("warden footprint: stopped (AFTER_UNINSTALL_UNREAD): tag:GetResources failed");
      expect(errors.join("")).toContain("AWS caller:");
      expect(output.join("")).not.toContain("stopped (");
      tagFailure = false;
      const approvalPath = join(dir, e.inventory.install_id, "uninstall-approval");
      const original = files.get(`/journal/${e.inventory.install_id}/uninstall-approval`)?.text ?? "";
      const approved = JSON.parse(original);
      for (const value of [
        "{",
        JSON.stringify({ ...approved, inventory: null }),
        ...[{ account: "222222222222" }, { region: "eu-west-1" }, { partition: "aws-cn" }, { install: "bbbbbbbb" }].map(
          (scope) => JSON.stringify({ ...approved, scope: { ...approved.scope, ...scope } }),
        ),
      ]) {
        output.length = 0;
        errors.length = 0;
        writeFileSync(approvalPath, value);
        expect(await call()).toBe(1);
        expect(output).toEqual([]);
        expect(errors.join("")).toMatch(/^warden footprint: stopped \(AFTER_UNINSTALL_JOURNAL\): /);
      }
      writeFileSync(approvalPath, original);
      const targetPath = join(dir, e.inventory.install_id, "uninstall-targets");
      const originalTargets = files.get(`/journal/${e.inventory.install_id}/uninstall-targets`)?.text ?? "";
      writeFileSync(targetPath, "{");
      expect(await call()).toBe(1);
      rmSync(targetPath);
      expect(await call()).toBe(1);
      writeFileSync(targetPath, originalTargets);
      const other = join(dir, "bbbbbbbb");
      mkdirSync(other);
      writeFileSync(join(other, "uninstall-approval"), original);
      expect(await call()).toBe(1);
      rmSync(other, { recursive: true });
      rmSync(approvalPath);
      // Without the journal, an exact owned access-log bucket can still be recognized by direct read.
      output.length = 0;
      errors.length = 0;
      expect(await call()).toBe(1);
      const unjudged = output.join("").trim().split("\n");
      expect(output.join("")).not.toContain("stopped (");
      expect(errors.join("")).toMatch(/^warden footprint: stopped \(AFTER_UNINSTALL_NO_JOURNAL\): /);
      expect(unjudged).toContain(
        "After uninstall: 3 confirmed tagged resources left in this Region; 1 kept; 0 could not be checked; 3 are AWS's records of deleted resources.",
      );
      expect(unjudged.filter((l) => l.startsWith("TAGGED"))).toHaveLength(3);
      expect(unjudged.filter((l) => l.startsWith("KEPT"))).toEqual([
        expect.stringContaining(`wardensec-edge-logs-${HUB_ACCOUNT}-${e.inventory.install_id}`),
      ]);
      expect(e.calls.slice(callsStart).every((c) => /^(Get|List|Describe)/.test(c.action))).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
  it("keeps the low-level command fail closed without a tag-search dependency", async () => {
    const out: string[] = [];
    const err: string[] = [];
    expect(
      await setupFootprint({
        read: async () => estate().inventory,
        view: "after_uninstall",
        stdout: (s) => out.push(s),
        stderr: (s) => err.push(s),
      }),
    ).toBe(1);
    expect(out).toEqual([]);
    expect(err.join("")).toMatch(/^warden footprint: stopped \(AFTER_UNINSTALL_UNREAD\): /);
  });
});
