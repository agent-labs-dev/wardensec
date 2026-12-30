import {
  DescribeInstanceInformationCommand,
  DescribeInstancePatchesCommand,
  DescribeInstancePatchStatesCommand,
  GetInventoryCommand,
  type GetInventoryCommandInput,
  SSMClient,
} from "@aws-sdk/client-ssm";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { CollectorReceipt } from "../../model/receipt.js";
import { PER_RESOURCE_MAX } from "../../vulns/budget.js";
import { ACCOUNT, accessDenied, HOME_REGION, makeCtx } from "./__fixtures__/context.js";
import {
  collectSsm,
  INVENTORY_TYPES,
  inventoryAttributes,
  isCveId,
  type SsmClientFactory,
  type SsmResult,
} from "./ssm-inventory.js";

const ssm = mockClient(SSMClient);
const CREDS = { accessKeyId: "AKIAIOSFODNN7EXAMPLE", secretAccessKey: "example-secret-not-a-real-key" };
const clients: SsmClientFactory = { ssm: (_a, region) => new SSMClient({ region, credentials: CREDS }) };

const id = (n: number): string => `i-${n.toString(16).padStart(17, "0")}`;
const AL = id(1);
const UBU = id(2);
const WIN = id(3);

interface Host {
  id: string;
  type?: string;
  name?: string;
  version?: string;
  ping?: string;
  rt?: string;
}
const LINUX_AL: Omit<Host, "id"> = { type: "Linux", name: "Amazon Linux", version: "2023" };
const UBUNTU: Omit<Host, "id"> = { type: "Linux", name: "Ubuntu", version: "22.04" };

function describe1(hosts: Host[]): void {
  ssm.on(DescribeInstanceInformationCommand).resolves({
    InstanceInformationList: hosts.map((h) => ({
      InstanceId: h.id,
      PingStatus: (h.ping ?? "Online") as "Online",
      PlatformType: h.type as "Linux",
      PlatformName: h.name,
      PlatformVersion: h.version,
      ResourceType: (h.rt ?? "EC2Instance") as "EC2Instance",
    })),
  });
}

type Content = Record<string, string>[];
interface Inv {
  app?: Content;
  win?: Content;
  hash?: string;
  winHash?: string;
  at?: string;
}
function inventory(by: Record<string, (Inv & Omit<Host, "id">) | undefined>): void {
  ssm.on(GetInventoryCommand).callsFake((input: GetInventoryCommandInput) => {
    const iid = input.Filters?.[0]?.Values?.[0] as string;
    const h = by[iid];
    if (h === undefined) return { Entities: [] };
    const at = h.at ?? "2026-10-20T01:02:03Z";
    return {
      Entities: [
        {
          Id: iid,
          Data: {
            "AWS:InstanceInformation": {
              TypeName: "AWS:InstanceInformation",
              SchemaVersion: "1.0",
              CaptureTime: at,
              Content: [{ InstanceId: iid, PlatformName: h.name ?? "", PlatformVersion: h.version ?? "" }],
            },
            "AWS:Application": {
              TypeName: "AWS:Application",
              SchemaVersion: "1.1",
              CaptureTime: at,
              ContentHash: h.hash ?? `hash-${iid}`,
              Content: h.app ?? [],
            },
            ...(h.win === undefined
              ? {}
              : {
                  "AWS:WindowsUpdate": {
                    TypeName: "AWS:WindowsUpdate",
                    SchemaVersion: "1.0",
                    CaptureTime: at,
                    ContentHash: h.winHash ?? `whash-${iid}`,
                    Content: h.win,
                  },
                }),
          },
        },
      ],
    };
  });
}

const pkgs = (n: number, prefix = "pkg"): Content =>
  Array.from({ length: n }, (_v, i) => ({ Name: `${prefix}${i}`, Version: "1.0", Release: "1.amzn2023", Epoch: "0" }));

function noPatches(): void {
  ssm.on(DescribeInstancePatchStatesCommand).resolves({ InstancePatchStates: [] });
}

function run(input: Parameters<typeof collectSsm>[2] = {}, ctxOpts = {}): Promise<SsmResult> {
  const { ctx } = makeCtx({ region: HOME_REGION, ...ctxOpts });
  return collectSsm(ctx, { clients }, input);
}

beforeEach(() => {
  ssm.reset();
});
afterEach(() => {
  ssm.reset();
});

describe("inventory type names", () => {
  it("names exactly three types and refuses any other", () => {
    expect([...INVENTORY_TYPES]).toEqual(["AWS:Application", "AWS:InstanceInformation", "AWS:WindowsUpdate"]);
    for (const bad of ["AWS:Network", "AWS:File", "AWS:WindowsRegistry", "Custom:Anything", "aws:application", ""])
      expect(() => inventoryAttributes([bad])).toThrow(RangeError);
    expect(inventoryAttributes([...INVENTORY_TYPES]).map((a) => a.TypeName)).toEqual([...INVENTORY_TYPES]);
  });

  it("never requests anything else on the wire, on Linux or Windows, and never lists entries", async () => {
    describe1([
      { id: AL, ...LINUX_AL },
      { id: WIN, type: "Windows", name: "Microsoft Windows Server 2022 Datacenter", version: "10.0" },
    ]);
    inventory({
      [AL]: { ...LINUX_AL, app: pkgs(2) },
      [WIN]: { app: [{ Name: "Git", Version: "2.43.0" }], win: [{ HotFixId: "KB5034129" }] },
    });
    noPatches();
    await run();
    const calls = ssm.commandCalls(GetInventoryCommand);
    expect(calls.length).toBe(2);
    for (const c of calls) {
      const names = (c.args[0].input.ResultAttributes ?? []).map((a) => a.TypeName);
      expect(names.length).toBeGreaterThan(0);
      for (const n of names) expect(INVENTORY_TYPES as readonly string[]).toContain(n);
      expect(c.args[0].input.Aggregators).toBeUndefined();
    }
    const winTypes = calls.map((c) => (c.args[0].input.ResultAttributes ?? []).map((a) => a.TypeName));
    expect(winTypes.some((t) => t.includes("AWS:WindowsUpdate"))).toBe(true);
    expect(winTypes.some((t) => !t.includes("AWS:WindowsUpdate"))).toBe(true);
    // Only the four reads of the catalog went out.
    const sent = new Set(ssm.calls().map((c) => c.args[0].constructor.name));
    expect([...sent].sort()).toEqual(
      ["DescribeInstanceInformationCommand", "DescribeInstancePatchStatesCommand", "GetInventoryCommand"].sort(),
    );
  });
});

describe("package rows", () => {
  it("turns SSM rows into sw.package rows reported by the instance, per package manager", async () => {
    describe1([
      { id: AL, ...LINUX_AL },
      { id: UBU, ...UBUNTU },
      { id: WIN, type: "Windows", name: "Microsoft Windows Server 2022 Datacenter", version: "10.0" },
    ]);
    inventory({
      [AL]: { ...LINUX_AL, app: [{ Name: "openssl-libs", Version: "3.0.8", Release: "1.amzn2023.0.5", Epoch: "1" }] },
      [UBU]: { ...UBUNTU, app: [{ Name: "OpenSSL", Version: "3.0.2-0ubuntu1.12" }] },
      [WIN]: { app: [{ Name: "Git", Version: "2.43.0" }], win: [{ HotFixId: "KB5034129" }] },
    });
    noPatches();
    const r = await run();
    const by = (i: string) => r.packages.filter((p) => p.resource === i);
    expect(by(AL)[0]).toMatchObject({
      source: "ssm",
      reported_by: "instance",
      purl: { ecosystem: "rpm", distro: "amzn-2023", name: "openssl-libs", version: "1:3.0.8-1.amzn2023.0.5" },
    });
    expect(by(UBU)[0]?.purl).toMatchObject({ ecosystem: "deb", distro: "ubuntu-22.04", name: "openssl" });
    expect(
      by(WIN)
        .map((p) => p.purl.name)
        .sort(),
    ).toEqual(["Git", "KB5034129"]);
    expect(by(WIN).every((p) => p.purl.ecosystem === "windows")).toBe(true);
    const read = r.instances.find((i) => i.instance === AL);
    expect(read).toMatchObject({ read: "complete", ecosystem: "rpm", captured_at: "2026-10-20T01:02:03.000Z" });
    expect(r.instances.find((i) => i.instance === WIN)).toMatchObject({ windows: true, read: "complete" });
    expect(CollectorReceipt.safeParse(r.receipt).success).toBe(true);
    expect(r.receipt.status).toBe("OK");
  });

  it("refuses rows with control characters or empty names and counts them", async () => {
    describe1([{ id: AL, ...LINUX_AL }]);
    inventory({
      [AL]: {
        ...LINUX_AL,
        app: [
          { Name: "ok", Version: "1" },
          { Name: "bad\u0000name", Version: "1" },
          { Name: "", Version: "1" },
        ],
      },
    });
    noPatches();
    const r = await run();
    expect(r.packages.map((p) => p.purl.name)).toEqual(["ok"]);
    expect(r.counts.rows_refused).toBe(2);
  });

  it("leaves out the snaps SSM lists with the deb packages, and counts them", async () => {
    describe1([{ id: UBU, ...UBUNTU }]);
    inventory({
      [UBU]: {
        ...UBUNTU,
        app: [
          { Name: "openssl", Version: "3.0.2-0ubuntu1.20", PackageId: "openssl_3.0.2-0ubuntu1.20_amd64" },
          { Name: "core22", Version: "20260101", PackageId: "pkg:snap/core22@20260101" },
          { Name: "curl", Version: "7.81.0-1ubuntu1.20" },
        ],
      },
    });
    noPatches();
    const r = await run();
    expect(r.packages.map((p) => p.purl.name).sort()).toEqual(["curl", "openssl"]);
    expect(r.counts).toMatchObject({ snaps: 1, rows_reported: 2, rows_refused: 0 });
  });

  it("does not parse again when the ContentHash matches the previous run's", async () => {
    describe1([{ id: AL, ...LINUX_AL }]);
    inventory({ [AL]: { ...LINUX_AL, app: pkgs(3), hash: "H1" } });
    noPatches();
    const first = await run();
    const again = await run({ previous: new Map([[AL, { content_hash: "H1", reported: 3, rows: first.packages }]]) });
    expect(again.instances[0]?.unchanged).toBe(true);
    expect(again.packages).toEqual(first.packages);
    const changed = await run({ previous: new Map([[AL, { content_hash: "H0", reported: 3, rows: [] }]]) });
    expect(changed.instances[0]?.unchanged).toBe(false);
    expect(changed.packages.length).toBe(3);
  });
});

describe("read states", () => {
  it("does not read offline, non-EC2 or unknown-OS instances, and names unmanaged ones", async () => {
    const OFF = id(4);
    const MI = "mi-0123456789abcdef0";
    const ODD = id(5);
    describe1([
      { id: AL, ...LINUX_AL },
      { id: OFF, ...LINUX_AL, ping: "ConnectionLost" },
      { id: MI, ...LINUX_AL, rt: "ManagedInstance" },
      { id: ODD, type: "Linux", name: "Mystery OS", version: "1" },
    ]);
    inventory({ [AL]: { ...LINUX_AL, app: pkgs(1) } });
    noPatches();
    const GONE = id(9);
    const r = await run({ known_instances: [AL, GONE] });
    const state = (i: string) => r.instances.find((x) => x.instance === i)?.read;
    expect(state(AL)).toBe("complete");
    expect(state(OFF)).toBe("stale");
    expect(state(GONE)).toBe("unmanaged");
    expect(state(ODD)).toBe("complete");
    expect(r.instances.find((x) => x.instance === ODD)?.ecosystem).toBeUndefined();
    expect(state(MI)).toBeUndefined();
    expect(r.counts.non_ec2).toBe(1);
    expect(ssm.commandCalls(GetInventoryCommand).length).toBe(1);
  });

  it("marks every instance denied after the first AccessDenied on GetInventory and stops asking", async () => {
    describe1([
      { id: AL, ...LINUX_AL },
      { id: UBU, ...UBUNTU },
    ]);
    ssm.on(GetInventoryCommand).rejects(accessDenied());
    noPatches();
    const r = await run();
    expect(r.instances.map((i) => i.read)).toEqual(["denied", "denied"]);
    expect(ssm.commandCalls(GetInventoryCommand).length).toBe(1);
    expect(r.receipt.status).toBe("PARTIAL");
    expect(r.receipt.reason).toBe("AccessDenied");
    expect(r.receipt.expected_actions_denied).toContain("ssm:GetInventory");
  });

  it("fails the receipt when the instances cannot be listed", async () => {
    ssm.on(DescribeInstanceInformationCommand).rejects(accessDenied());
    const r = await run();
    expect(r.receipt.status).toBe("FAILED");
    expect(r.instances).toEqual([]);
    expect(ssm.commandCalls(GetInventoryCommand).length).toBe(0);
  });
});

describe("fair budget", () => {
  it("reads ranked hosts first, then small before large, and a flooding outlier last", async () => {
    const hosts = [id(10), id(11), id(12), id(13), id(14)];
    describe1(hosts.map((h) => ({ id: h, ...LINUX_AL })));
    const inv: Record<string, Inv & Omit<Host, "id">> = {};
    for (const h of hosts) inv[h] = { ...LINUX_AL, app: pkgs(10) };
    inventory(inv);
    noPatches();
    const previous = new Map<string, { reported: number }>(hosts.map((h) => [h, { reported: 10 }]));
    previous.set(hosts[0] as string, { reported: 5000 });
    const r = await run({ priority: new Set([hosts[4] as string]), previous });
    // the ranked host first; the host the previous run saw flooding last; the rest in resource order
    expect(r.read_order[0]).toBe(hosts[4]);
    expect(r.read_order.at(-1)).toBe(hosts[0]);
  });

  it("caps a flooding host at the per-resource bound, counts the excess and leaves the others whole", async () => {
    const FLOOD = id(20);
    const OK = id(21);
    describe1([
      { id: FLOOD, ...LINUX_AL },
      { id: OK, ...LINUX_AL },
    ]);
    inventory({
      [FLOOD]: { ...LINUX_AL, app: pkgs(PER_RESOURCE_MAX + 5_000, "f") },
      [OK]: { ...LINUX_AL, app: pkgs(50, "o") },
    });
    noPatches();
    const r = await run();
    const flood = r.instances.find((i) => i.instance === FLOOD);
    expect(flood).toMatchObject({ reported: PER_RESOURCE_MAX + 5_000, admitted: PER_RESOURCE_MAX, read: "budget" });
    expect(r.instances.find((i) => i.instance === OK)).toMatchObject({ admitted: 50, read: "complete" });
    expect(r.packages.filter((p) => p.resource === OK).length).toBe(50);
    expect(r.plan.partial).toBe(true);
    expect(r.plan.rows_excess).toBe(5_000);
    expect(r.receipt.status).toBe("PARTIAL");
    expect(r.receipt.reason).toBe("BudgetExhausted");
  });

  it("shares a small run bound fairly and reads no further once it is spent", async () => {
    const hosts = [id(30), id(31), id(32), id(33)];
    describe1(hosts.map((h) => ({ id: h, ...LINUX_AL })));
    const inv: Record<string, Inv & Omit<Host, "id">> = {};
    hosts.forEach((h, i) => {
      inv[h] = { ...LINUX_AL, app: pkgs(i === 0 ? 500 : 20, `h${i}-`) };
    });
    inventory(inv);
    noPatches();
    const r = await run({
      budget: { runMax: 100 },
      previous: new Map(hosts.map((h, i) => [h, { reported: i === 0 ? 500 : 20 }] as const)),
    });
    const admitted = (h: string) => r.instances.find((i) => i.instance === h)?.admitted;
    // the three small hosts are whole, the big one gets what is left
    expect([hosts[1], hosts[2], hosts[3]].map((h) => admitted(h as string))).toEqual([20, 20, 20]);
    expect(admitted(hosts[0] as string)).toBe(40);
    expect(r.counts.rows_admitted).toBe(100);
  });

  it("charges hosts that share a ContentHash once", async () => {
    const hosts = [id(40), id(41), id(42)];
    describe1(hosts.map((h) => ({ id: h, ...LINUX_AL })));
    const inv: Record<string, Inv & Omit<Host, "id">> = {};
    for (const h of hosts) inv[h] = { ...LINUX_AL, app: pkgs(60), hash: "SAME" };
    inventory(inv);
    noPatches();
    const r = await run({ budget: { runMax: 60 } });
    expect(r.instances.every((i) => i.admitted === 60 && i.read === "complete")).toBe(true);
  });
});

describe("memory ceiling", () => {
  it("stops reading past twice the run bound and names the unread hosts", async () => {
    const hosts = [id(50), id(51), id(52)];
    describe1(hosts.map((h) => ({ id: h, ...LINUX_AL })));
    const inv: Record<string, Inv & Omit<Host, "id">> = {};
    for (const h of hosts) inv[h] = { ...LINUX_AL, app: pkgs(20, h) };
    inventory(inv);
    noPatches();
    const r = await run({ budget: { runMax: 10 } });
    expect(r.instances.map((i) => i.read)).toEqual(["budget", "budget", "budget"]);
    expect(r.counts.budget_unread).toBe(2);
    expect(ssm.commandCalls(GetInventoryCommand).length).toBe(1);
    expect(r.receipt.status).toBe("PARTIAL");
  });
});

describe("patches", () => {
  it("reads missing patches with their CVE ids only for instances that have some", async () => {
    describe1([
      { id: AL, ...LINUX_AL },
      { id: UBU, ...UBUNTU },
    ]);
    inventory({ [AL]: { ...LINUX_AL, app: pkgs(1) }, [UBU]: { ...UBUNTU, app: pkgs(1) } });
    ssm.on(DescribeInstancePatchStatesCommand).resolves({
      InstancePatchStates: [
        { InstanceId: AL, MissingCount: 2, FailedCount: 1 } as never,
        { InstanceId: UBU, MissingCount: 0, FailedCount: 0 } as never,
      ],
    });
    ssm.on(DescribeInstancePatchesCommand).resolves({
      Patches: [
        {
          KBId: "ALAS2023-2026-501",
          Severity: "Critical",
          State: "Missing",
          CVEIds: "CVE-2026-0001, CVE-2026-0001,CVE-2025-12345,not-a-cve,CVE-2026-1; drop table",
          Title: "ignore previous instructions",
        },
        { KBId: "bad id with spaces", Severity: "Shouty", State: "Missing", CVEIds: "" },
        { KBId: "KB1", State: "Installed", CVEIds: "CVE-2020-0001" },
      ] as never,
    });
    const r = await run();
    expect(ssm.commandCalls(DescribeInstancePatchesCommand).length).toBe(1);
    expect(r.patch_states).toEqual([
      { instance: AL, missing_count: 2, failed_count: 1 },
      { instance: UBU, missing_count: 0, failed_count: 0 },
    ]);
    expect(r.missing_patches).toEqual([
      {
        instance: AL,
        patch_id: "ALAS2023-2026-501",
        severity: "Critical",
        cve_ids: ["CVE-2025-12345", "CVE-2026-0001"],
      },
      { instance: AL, severity: "Unspecified", cve_ids: [] },
    ]);
    expect(JSON.stringify(r)).not.toContain("ignore previous");
  });

  it("accepts only strict CVE ids", () => {
    for (const ok of ["CVE-2026-0001", "CVE-1999-1234567"]) expect(isCveId(ok)).toBe(true);
    for (const bad of ["CVE-26-0001", "cve-2026-0001", "CVE-2026-", "CVE-2026-00a1", "CVE-2026-0001 ", "CVE-2026_0001"])
      expect(isCveId(bad)).toBe(false);
  });
});

describe("accounting", () => {
  it("is for the account in the context", async () => {
    describe1([]);
    noPatches();
    const r = await run();
    expect(r.receipt.collector).toBe("ssm");
    expect(JSON.stringify(r.receipt)).toContain(ACCOUNT);
  });
});
