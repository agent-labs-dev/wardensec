import { describe, expect, it } from "vitest";
import { z } from "zod";
import { uninstallEstate } from "../install/__fixtures__/uninstall-estate.js";
import { AWS_SDK_CLIENTS, AwsCallError, type AwsService, type SdkLoader } from "../install/aws-call.js";
import { readOnlyAws } from "../install/checks/types.js";
import { CREDS } from "../testing/__fixtures__/awslite-fake.js";
import { bootstrapEstate, ESTATE_ACCOUNT, ESTATE_NOW } from "./__fixtures__/bootstrap-estate.js";
import { memoryNamesIo, retainedWorld, withdrawnZoneJournal } from "./__fixtures__/retained-estate.js";
import { missingStackError, SdkError } from "./__fixtures__/sdk.js";
import { setupAws } from "./aws.js";
import { cleanupReceipt, recordCleanup } from "./cleanup-receipt.js";
import { CREDENTIALS_PKG } from "./credentials.js";
import { uninstallEntry } from "./uninstall-entry.js";

const HUB_ACCOUNT = "111111111111";
const REGION = "us-east-1";

type Files = Map<string, { text: string; mode: number }>;

function seededFiles(install: string): Files {
  const files: Files = new Map();
  files.set("/journal/install-id", { text: `${install}\n`, mode: 0o600 });
  files.set("/journal/journal.ndjson", { text: '{"step":"A01"}\n', mode: 0o600 });
  return files;
}

describe("setup-side workstation cleanup seal", () => {
  it("never seals during preview even when invoked directly", () => {
    const files = seededFiles("abcd2345");
    const io = memoryNamesIo(files);
    recordCleanup({ journalDir: "/journal", preview: true }, io);
    expect(files.has("/journal/removal-complete")).toBe(false);

    recordCleanup({ journalDir: "/journal" }, io);
    expect(files.get("/journal/removal-complete")?.text).toBe(cleanupReceipt("/journal", io));
  });

  it("does not seal on a deferred signed uninstall wait that exits 0", async () => {
    const e = uninstallEstate({
      ecs: {},
      decommission: false,
    });
    const files = seededFiles(e.inventory.install_id);
    let clock = e.clock();
    e.clock = () => clock;
    const r = await uninstallEntry({
      aws: setupAws({ region: REGION, loader: e.loader }),
      readOnly: readOnlyAws({ region: REGION, loader: e.loader }),
      loader: e.loader,
      transport: e.transport,
      region: REGION,
      account: HUB_ACCOUNT,
      partition: "aws",
      caller: `arn:aws:sts::${HUB_ACCOUNT}:assumed-role/Admin/you`,
      sessionEnds: new Date(clock + 30_000),
      wait: true,
      ask: () => Promise.resolve(e.inventory.install_id),
      print: () => undefined,
      now: () => clock,
      sleep: (ms) => {
        clock += ms;
        return Promise.resolve();
      },
      fold: e.fold,
      journalDir: "/journal",
      namesIo: withdrawnZoneJournal(memoryNamesIo(files)),
    });
    expect(r).toEqual({ exit: 0, code: null });
    expect(files.has("/journal/removal-complete")).toBe(false);
  });

  it("does not seal a stopped preview and seals only a completed signed removal", async () => {
    const e = uninstallEstate({ ecs: {} });
    const previewFiles = seededFiles(e.inventory.install_id);
    let clock = e.clock();
    e.clock = () => clock;
    const preview = await uninstallEntry({
      aws: setupAws({ region: REGION, loader: e.loader }),
      readOnly: readOnlyAws({ region: REGION, loader: e.loader }),
      loader: e.loader,
      transport: e.transport,
      region: REGION,
      account: HUB_ACCOUNT,
      partition: "aws",
      caller: `arn:aws:sts::${HUB_ACCOUNT}:assumed-role/Admin/you`,
      preview: true,
      stopped: { release: null },
      ask: () => Promise.resolve(""),
      print: () => undefined,
      now: () => clock,
      sleep: (ms) => {
        clock += ms;
        return Promise.resolve();
      },
      fold: e.fold,
      journalDir: "/journal",
      namesIo: memoryNamesIo(previewFiles),
    });
    expect(previewFiles.has("/journal/removal-complete")).toBe(false);
    expect(preview.exit).toBe(1);

    const files = seededFiles(e.inventory.install_id);
    const io = withdrawnZoneJournal(memoryNamesIo(files));
    const finished = await uninstallEntry({
      aws: setupAws({ region: REGION, loader: e.loader }),
      readOnly: readOnlyAws({ region: REGION, loader: e.loader }),
      loader: e.loader,
      transport: e.transport,
      region: REGION,
      account: HUB_ACCOUNT,
      partition: "aws",
      caller: `arn:aws:sts::${HUB_ACCOUNT}:assumed-role/Admin/you`,
      ask: () => Promise.resolve(e.inventory.install_id),
      print: () => undefined,
      now: () => clock,
      sleep: (ms) => {
        clock += ms;
        return Promise.resolve();
      },
      fold: e.fold,
      journalDir: "/journal",
      namesIo: io,
    });
    expect(finished).toEqual({ exit: 0, code: null });
    expect(files.get("/journal/removal-complete")?.text).toBe(cleanupReceipt("/journal", io));
  });

  it("seals a completed signed removal that finishes directly without UNINSTALL_AFTER_HUB", async () => {
    const e = uninstallEstate();
    let clock = e.clock();
    e.clock = () => clock;
    const files = seededFiles(e.inventory.install_id);
    const io = withdrawnZoneJournal(memoryNamesIo(files));
    const lines: string[] = [];
    const finished = await uninstallEntry({
      aws: setupAws({ region: REGION, loader: e.loader }),
      readOnly: readOnlyAws({ region: REGION, loader: e.loader }),
      loader: e.loader,
      transport: e.transport,
      region: REGION,
      account: HUB_ACCOUNT,
      partition: "aws",
      caller: `arn:aws:sts::${HUB_ACCOUNT}:assumed-role/Admin/you`,
      ask: () => Promise.resolve(e.inventory.install_id),
      print: (l) => lines.push(...l),
      now: () => clock,
      sleep: (ms) => {
        clock += ms;
        return Promise.resolve();
      },
      fold: e.fold,
      journalDir: "/journal",
      namesIo: io,
    });
    expect(finished, lines.join("\n")).toEqual({ exit: 0, code: null });
    expect(lines).toContain("Uninstall finished.");
    expect(files.get("/journal/removal-complete")?.text).toBe(cleanupReceipt("/journal", io));
  });

  it("seals a stopped removal only when resources were removed, never on nothing", async () => {
    const loaderFor = (w: ReturnType<typeof retainedWorld>): SdkLoader => {
      const byPkg = new Map<string, { service: AwsService; spec: { pkg: string; client: string } }>(
        Object.entries(AWS_SDK_CLIENTS).map(([svc, spec]) => [spec.pkg, { service: svc as AwsService, spec }]),
      );
      return (pkg) => {
        if (pkg === CREDENTIALS_PKG)
          return Promise.resolve({ fromNodeProviderChain: () => () => Promise.resolve(CREDS) });
        const hit = byPkg.get(pkg);
        if (!hit) return Promise.reject(new Error(`unexpected package ${pkg}`));
        const { service, spec } = hit;
        class Client {
          async send(cmd: { action: string; input: Record<string, unknown> }): Promise<unknown> {
            try {
              return await w.aws.call(service, cmd.action, cmd.input, z.unknown(), { region: REGION });
            } catch (err) {
              if (err instanceof AwsCallError) {
                if (
                  service === "cloudformation" &&
                  cmd.action === "DescribeStacks" &&
                  err.code === "ValidationError" &&
                  err.detail === "Stack does not exist"
                )
                  throw missingStackError(cmd.input.StackName);
                throw new SdkError(err.code, err.httpStatus ?? 400);
              }
              throw err;
            }
          }
        }
        return Promise.resolve(
          new Proxy({} as Record<string, unknown>, {
            get(_t, name) {
              if (name === spec.client) return Client;
              if (typeof name === "string" && name.endsWith("Command")) {
                const action = name.slice(0, -"Command".length);
                return class {
                  readonly action = action;
                  constructor(readonly input: Record<string, unknown>) {}
                };
              }
              return undefined;
            },
          }),
        );
      };
    };

    const emptyEstate = bootstrapEstate();
    emptyEstate.home(REGION);
    const emptyWorld = retainedWorld(emptyEstate, {});
    const emptyFiles = seededFiles("abcd2345");
    const emptyLoader = loaderFor(emptyWorld);
    const nothing = await uninstallEntry({
      aws: setupAws({ region: REGION, loader: emptyLoader }),
      readOnly: readOnlyAws({ region: REGION, loader: emptyLoader }),
      loader: emptyLoader,
      credentials: CREDS,
      transport: emptyWorld.transport,
      region: REGION,
      account: ESTATE_ACCOUNT,
      partition: "aws",
      caller: `arn:aws:sts::${ESTATE_ACCOUNT}:assumed-role/Admin/you`,
      stopped: { release: null },
      ask: () => Promise.resolve("abcd2345"),
      print: () => undefined,
      now: () => ESTATE_NOW,
      sleep: () => Promise.resolve(),
      journalDir: "/journal",
      namesIo: memoryNamesIo(emptyFiles),
    });
    expect(nothing).toEqual({ exit: 0, code: null });
    expect(emptyFiles.has("/journal/removal-complete")).toBe(false);

    const stoppedEstate = bootstrapEstate();
    stoppedEstate.home(REGION);
    stoppedEstate.stacks.set("wardensec-base", {
      status: "CREATE_COMPLETE",
      parameters: {
        InstallId: "abcd2345",
        InstallerTrust: "iam-role",
        InstallerPrincipals: `arn:aws:iam::${ESTATE_ACCOUNT}:role/Admin`,
      },
      outputs: { DeployWindowProtocol: "1" },
    });
    const stoppedWorld = retainedWorld(stoppedEstate, {});
    const stoppedFiles = seededFiles("abcd2345");
    const stoppedIo = memoryNamesIo(stoppedFiles);
    const lines: string[] = [];
    const stoppedLoader = loaderFor(stoppedWorld);
    const removed = await uninstallEntry({
      aws: setupAws({ region: REGION, loader: stoppedLoader }),
      readOnly: readOnlyAws({ region: REGION, loader: stoppedLoader }),
      loader: stoppedLoader,
      credentials: CREDS,
      transport: stoppedWorld.transport,
      region: REGION,
      account: ESTATE_ACCOUNT,
      partition: "aws",
      caller: `arn:aws:sts::${ESTATE_ACCOUNT}:assumed-role/Admin/you`,
      stopped: { release: null },
      ask: () => Promise.resolve("abcd2345"),
      print: (l) => lines.push(...l),
      now: () => ESTATE_NOW,
      sleep: () => Promise.resolve(),
      journalDir: "/journal",
      namesIo: stoppedIo,
    });
    expect(removed, lines.join("\n")).toEqual({ exit: 0, code: null });
    expect(stoppedFiles.get("/journal/removal-complete")?.text).toBe(cleanupReceipt("/journal", stoppedIo));
  });
});
