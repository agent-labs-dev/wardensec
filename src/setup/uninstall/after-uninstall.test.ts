import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, expect, it, onTestFinished, vi } from "vitest";
import {
  asInstances,
  expectedRows,
  HUB,
  inventory,
  liveOf,
  MEMBER_A,
  MEMBER_B,
  templateBody,
} from "../../footprint/__fixtures__/uninstall.js";
import { expectedFromTemplate } from "../../footprint/expected.js";
import { buildInventory } from "../../footprint/inventory.js";
import { progressLines, readProgress } from "../../footprint/uninstall-progress.js";
import { EDGE_LOG_BUCKET, uninstallEstate } from "../../install/__fixtures__/uninstall-estate.js";
import { expectUninstallWrites, signedUninstallScope } from "../../install/__fixtures__/uninstall-writes.js";
import { readOnlyAws } from "../../install/checks/types.js";
import { KubeClient } from "../../install/kube/client.js";
import { stackEvidence } from "../../install/removal-evidence.js";
import type { JsonValue } from "../../model/primitives.js";
import { jsonAnswer } from "../../testing/__fixtures__/awslite-fake.js";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import { memoryNamesIo, withdrawnZoneJournal } from "../__fixtures__/retained-estate.js";
import { SdkError, type SdkHandler } from "../__fixtures__/sdk.js";
import { setupAws } from "../aws.js";
import { setupDispatch } from "../dispatch.js";
import * as kubeApply from "../kube-apply.js";
import { baselineFile, captureSharedBaseline, foundingBaseline } from "../shared-baseline.js";
import { uninstallEntry } from "../uninstall-entry.js";
import { nameProof, stoppedApproval } from "./local-approval.js";
import { type NameRow, writeNames } from "./names.js";
import { targetsJournal, UNINSTALL_STACKS } from "./targets.js";

// The final search after a complete EKS removal: every stack was deleted, yet
// the tagging index still listed Defend's key, which the Defend stack's delete had scheduled for deletion, and the NAT
// gateway and peering connection deleted with that stack an hour before. Over the production composition, only AWS
// replaced: each listed resource is read from its own service, and what AWS keeps of a deleted resource is said as
// such, never as a leftover.

const HUB_ACCOUNT = "111111111111";
const REGION = "us-east-1";
const DAY = 86_400_000;
const base = `arn:aws:ec2:${REGION}:${HUB_ACCOUNT}:`;
const KEY = `arn:aws:kms:${REGION}:${HUB_ACCOUNT}:key/fda89d84-faf9-4f6b-86b6-2bf504fdedf0`;
const NAT = `${base}natgateway/nat-06b77bf81b8794ca8`;
const PCX = `${base}vpc-peering-connection/pcx-07b76780c1e6cb293`;
const LIVE = [KEY, NAT, PCX];
// The other kinds of the table in their deleted states.
const INSTANCE = `${base}instance/i-00000000000000001`;
const VOLUME = `${base}volume/vol-00000000000000001`;
const ENDPOINT = `${base}vpc-endpoint/vpce-00000000000000001`;
const PROFILE = `arn:aws:signer:${REGION}:${HUB_ACCOUNT}:/signing-profiles/wardensec_example`;
const STACK = `arn:aws:cloudformation:${REGION}:${HUB_ACCOUNT}:stack/wardensec-edge/00000000-0000-0000-0000-000000000001`;
const FURTHER = [INSTANCE, VOLUME, ENDPOINT, PROFILE, STACK];

type Hosting = "eks" | "ecs";
type Nat = "deleted" | "available" | "denied";

function estate(hosting: Hosting, o: { nat?: Nat; key?: "denied"; further?: true } = {}) {
  const start = Date.parse("2026-10-23T10:00:00Z");
  const one =
    (field: string, key: string, row: (id: string) => Record<string, unknown>): SdkHandler =>
    (i) => {
      const id = (i[`${key}s`] as string[])[0] as string;
      return { [field]: [{ [key]: id, ...row(id) }] };
    };
  const reads: Record<string, SdkHandler> = {
    "ec2:DescribeNatGateways":
      o.nat === "denied"
        ? () => {
            throw new SdkError("UnauthorizedOperation", 403);
          }
        : one("NatGateways", "NatGatewayId", () => ({ State: o.nat ?? "deleted" })),
    "ec2:DescribeVpcPeeringConnections": one("VpcPeeringConnections", "VpcPeeringConnectionId", () => ({
      Status: { Code: "deleted", Message: "Deleted by 111111111111" },
    })),
    "ec2:DescribeInstances": (i) => ({
      Reservations: [{ Instances: [{ InstanceId: (i.InstanceIds as string[])[0], State: { Name: "terminated" } }] }],
    }),
    "ec2:DescribeVolumes": one("Volumes", "VolumeId", () => ({ State: "deleted" })),
    "ec2:DescribeVpcEndpoints": one("VpcEndpoints", "VpcEndpointId", () => ({ State: "deleted" })),
    "signer:GetSigningProfile": () => ({ arn: PROFILE, status: "Canceled" }),
  };
  const e = uninstallEstate({
    ...(hosting === "ecs" ? { ecs: {} } : {}),
    historicalTags: [...LIVE, ...(o.further ? FURTHER : [])],
    historicalReads: reads,
    historicalKeys: {
      [KEY]: o.key ?? { KeyState: "PendingDeletion", DeletionDate: (start + 30 * DAY) / 1000 },
    },
  });
  return e;
}

async function run(
  e: ReturnType<typeof uninstallEstate>,
  files = new Map<string, { text: string; mode: number }>(),
  options: { real?: boolean; skipRestoration?: boolean } = {},
) {
  const printed: string[] = [];
  let clock = e.clock();
  e.clock = () => clock;
  const callsStart = e.calls.length;
  const writesStart = e.otherWrites.length;
  let approved = false;
  const r = await uninstallEntry({
    aws: setupAws({ region: REGION, loader: e.loader }),
    readOnly: readOnlyAws({ region: REGION, loader: e.loader }),
    loader: e.loader,
    transport: e.transport,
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
    ...(options.real ? {} : { fold: e.fold }),
    ...(options.skipRestoration ? { skipRestoration: true } : {}),
    journalDir: "/journal",
    namesIo: withdrawnZoneJournal(memoryNamesIo(files)),
  });
  expectUninstallWrites([...e.calls.slice(callsStart), ...e.otherWrites.slice(writesStart)], approved, (write) =>
    signedUninstallScope(e, write),
  );
  const last = e.progress.at(-1);
  const progress = last === undefined ? null : readProgress(JSON.parse(last.slice(last.indexOf("\n") + 1)));
  return { r, printed, progress };
}

/** `warden footprint --after-uninstall` from the journal the uninstall left, as a person runs it later. */
async function footprint(
  e: ReturnType<typeof uninstallEstate>,
  files: Map<string, { text: string; mode: number }>,
  columns?: number,
) {
  const dir = makeTempDir("after-uninstall-");
  try {
    for (const [path, file] of files) {
      const target = join(dir, path.slice("/journal/".length));
      mkdirSync(dirname(target), { recursive: true });
      writeFileSync(target, file.text, { mode: file.mode });
    }
    const output: string[] = [];
    const out: string[] = [];
    const err: string[] = [];
    const writes = [...e.otherWrites];
    const code = await setupDispatch(["setup", "footprint", "--after-uninstall"], {
      env: { AWS_REGION: REGION, WARDEN_JOURNAL_DIR: dir },
      stdout: (s) => {
        output.push(s);
        out.push(s);
      },
      stderr: (s) => {
        output.push(s);
        err.push(s);
      },
      isTTY: false,
      ...(columns === undefined ? {} : { stdoutIsTTY: true, stdoutColumns: () => columns }),
      exists: () => false,
      loader: e.loader,
      awsTransport: e.transport,
      now: e.clock,
    });
    expect(e.otherWrites).toEqual(writes);
    return { code, lines: output.join("").split("\n"), out: out.join(""), err: err.join("") };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const count = (printed: readonly string[]) => printed.find((l) => l.startsWith("After uninstall:"));
const RECORDS_LINE = "AWS records for resources deleted or being deleted. Some records remain after deletion.";
// Rejoin indented continuation lines from terminal wrapping back onto their labelled row.
function unwrapped(lines: readonly string[]): string[] {
  const out: string[] = [];
  for (const line of lines) {
    if (
      /^ {2,}\S/.test(line) &&
      out.length > 0 &&
      /^(?:AWS-RECORD|UNCHECKED|SHOULD-NOT|KEPT|STALE|TAGGED)\s/.test(out.at(-1) ?? "")
    ) {
      out[out.length - 1] = `${out.at(-1)} ${line.trimStart()}`;
    } else out.push(line);
  }
  return out;
}

it("keeps the stopped install's edge access logs in the footprint and prints the manual command", async () => {
  const install = "abcd2345";
  const name = `wardensec-edge-logs-${HUB_ACCOUNT}-${install}`;
  const arn = `arn:aws:s3:::${name}`;
  const e = uninstallEstate({
    historicalReads: {
      "s3:HeadBucket": (input) => {
        expect(input).toMatchObject({ Bucket: name, ExpectedBucketOwner: HUB_ACCOUNT });
        return {};
      },
      "s3:GetBucketTagging": () => ({ TagSet: [{ Key: "wardensec:install", Value: install }] }),
    },
  });
  e.stacks.clear();
  const result = await footprint(
    {
      ...e,
      transport: (request) =>
        request.headers["x-amz-target"] === "ResourceGroupsTaggingAPI_20170126.GetResources"
          ? Promise.resolve(
              jsonAnswer({
                ResourceTagMappingList: [
                  {
                    ResourceARN: arn,
                    Tags: [{ Key: "wardensec:install", Value: install }],
                  },
                ],
              }),
            )
          : e.transport(request),
    },
    new Map(),
  );
  expect(result.code, result.lines.join("\n")).toBe(1);
  expect(result.err).toMatch(/^warden footprint: stopped \(AFTER_UNINSTALL_NO_JOURNAL\): [^\n]+\n$/);
  expect(result.out).not.toContain("stopped (");
  expect(result.out).toContain("KEPT ");
  expect(result.lines).toContain(`${name}: Kept as the record of who reached the console.`);
  expect(result.lines.some((line) => line.includes(`aws s3 rb s3://${name} --force --region ${REGION}`))).toBe(true);
});

it.each(["stopped", "beside signed"] as const)("reads completed V2 stopped receipts %s", async (mode) => {
  const install = "abcd2345";
  const name = `wardensec-edge-logs-${HUB_ACCOUNT}-${install}`;
  const scope = { install, account: HUB_ACCOUNT, region: REGION, partition: "aws", deployRoleSuffix: "V2" as const };
  const stack = `arn:aws:cloudformation:${REGION}:${HUB_ACCOUNT}:stack/wardensec-edge/00000000-0000-0000-0000-000000000123`;
  const e = uninstallEstate({
    historicalReads: {
      "s3:HeadBucket": (input) => {
        if (input.Bucket !== name) throw new SdkError("NotFound", 404);
        return {};
      },
      "s3:GetBucketTagging": (input) => ({
        TagSet: [{ Key: "wardensec:install", Value: input.Bucket === name ? install : e.inventory.install_id }],
      }),
    },
  });
  const files = new Map<string, { text: string; mode: number }>();
  let transport = e.transport;
  if (mode === "beside signed") expect((await run(e, files)).r.exit).toBe(0);
  else {
    e.stacks.clear();
    transport = (request) =>
      request.headers["x-amz-target"] === "ResourceGroupsTaggingAPI_20170126.GetResources"
        ? Promise.resolve(
            jsonAnswer({
              ResourceTagMappingList: [
                { ResourceARN: `arn:aws:s3:::${name}`, Tags: [{ Key: "wardensec:install", Value: install }] },
              ],
            }),
          )
        : e.transport(request);
  }
  const io = memoryNamesIo(files);
  const journal = targetsJournal(io, "/journal", scope, "stopped");
  const targets = Object.fromEntries(UNINSTALL_STACKS.map((n) => [n, n === "wardensec-edge" ? stack : null]));
  const row: NameRow = { verb: "keep", reason: "access_logs", kind: "AWS::S3::Bucket", name };
  journal.approve(targets);
  stoppedApproval(io, "/journal", scope, targets).save(new Map(), [], [], [nameProof(row)], {
    "wardensec-edge": await stackEvidence(() => Promise.resolve({ items: [], next: null })),
  });
  journal.record("wardensec-edge", stack);
  expect(writeNames(io, "/journal", { ...scope, read: "", rows: [row] }, e.clock(), { stopped: true })).toEqual({
    state: "written",
  });
  const result = await footprint({ ...e, transport }, files);
  expect(result.code, result.lines.join("\n")).toBe(0);
  for (const suffix of ["complete-wardensec-edge", "targets", "approval"]) {
    const path = `/journal/${install}/uninstall-stopped-${suffix}`;
    for (const text of [null, "{"]) {
      const broken = new Map(files);
      if (text === null) expect(broken.delete(path)).toBe(true);
      else broken.set(path, { text, mode: 0o600 });
      const failed = await footprint(e, broken);
      expect(failed.code, suffix).toBe(1);
      expect(failed.err).toContain("AFTER_UNINSTALL_JOURNAL");
      expect(failed.out).toBe("");
    }
  }
  expect(result.lines).toContain(`${name}: Kept as the record of who reached the console.`);
  expect(result.lines.some((line) => line.includes(`aws s3 rb s3://${name} --force --region ${REGION}`))).toBe(true);
});

// A verified stopped-removal journal judges only its own removed install. Earlier installs in the same account
// keep their own leftovers out of this verdict, and a genuine leftover of the removed install is named as one,
// never as a missing journal on a machine that holds the journal.
it("scopes the stopped footprint to the removed install and names its own leftovers", async () => {
  const install = "abcd2345";
  const other = "efgh2345";
  const name = `wardensec-edge-logs-${HUB_ACCOUNT}-${install}`;
  const nat = `arn:aws:ec2:${REGION}:${HUB_ACCOUNT}:natgateway/nat-06b77bf81b8794ca8`;
  const scope = { install, account: HUB_ACCOUNT, region: REGION, partition: "aws", deployRoleSuffix: "V2" as const };
  const stack = `arn:aws:cloudformation:${REGION}:${HUB_ACCOUNT}:stack/wardensec-edge/00000000-0000-0000-0000-000000000123`;
  const build = async (natInstall: string) => {
    const e = uninstallEstate({
      historicalReads: {
        "s3:HeadBucket": (input) => {
          if (input.Bucket !== name) throw new SdkError("NotFound", 404);
          return {};
        },
        "s3:GetBucketTagging": () => ({ TagSet: [{ Key: "wardensec:install", Value: install }] }),
        "ec2:DescribeNatGateways": (input) => ({
          NatGateways: [{ NatGatewayId: (input.NatGatewayIds as string[])[0], State: "available" }],
        }),
      },
    });
    e.stacks.clear();
    const files = new Map<string, { text: string; mode: number }>();
    const io = memoryNamesIo(files);
    const journal = targetsJournal(io, "/journal", scope, "stopped");
    const targets = Object.fromEntries(UNINSTALL_STACKS.map((n) => [n, n === "wardensec-edge" ? stack : null]));
    const row: NameRow = { verb: "keep", reason: "access_logs", kind: "AWS::S3::Bucket", name };
    journal.approve(targets);
    stoppedApproval(io, "/journal", scope, targets).save(new Map(), [], [], [nameProof(row)], {
      "wardensec-edge": await stackEvidence(() => Promise.resolve({ items: [], next: null })),
    });
    journal.record("wardensec-edge", stack);
    expect(writeNames(io, "/journal", { ...scope, read: "", rows: [row] }, e.clock(), { stopped: true })).toEqual({
      state: "written",
    });
    const transport = (request: Parameters<typeof e.transport>[0]) =>
      request.headers["x-amz-target"] === "ResourceGroupsTaggingAPI_20170126.GetResources"
        ? Promise.resolve(
            jsonAnswer({
              ResourceTagMappingList: [
                { ResourceARN: `arn:aws:s3:::${name}`, Tags: [{ Key: "wardensec:install", Value: install }] },
                { ResourceARN: nat, Tags: [{ Key: "wardensec:install", Value: natInstall }] },
              ],
            }),
          )
        : e.transport(request);
    return footprint({ ...e, transport }, files);
  };

  const unrelated = await build(other);
  expect(unrelated.code, unrelated.lines.join("\n")).toBe(0);
  expect(unrelated.lines.join("\n")).not.toContain("AFTER_UNINSTALL_NO_JOURNAL");
  expect(unrelated.lines.join("\n")).not.toContain(nat);

  const own = await build(install);
  expect(own.code, own.lines.join("\n")).toBe(1);
  expect(own.lines.join("\n")).toContain(nat);
  expect(own.lines.join("\n")).toContain(`Resources tagged with the removed install (${install}) are still present`);
  expect(own.lines.join("\n")).not.toContain("AFTER_UNINSTALL_NO_JOURNAL");
  expect(own.lines.join("\n")).not.toContain("No approved removal journal is on this machine");
});

type TagRow = { ResourceARN: string; Tags: { Key: string; Value: string }[] };

async function stoppedFootprint(
  rowsForKey: (key: string) => TagRow[],
  reads: Record<string, SdkHandler> = {},
  rows: NameRow[] = [],
  locked?: { authority: string; state: string },
) {
  const install = "abcd2345";
  const scope = { install, account: HUB_ACCOUNT, region: REGION, partition: "aws", deployRoleSuffix: "V2" as const };
  const stack = `arn:aws:cloudformation:${REGION}:${HUB_ACCOUNT}:stack/wardensec-edge/00000000-0000-0000-0000-000000000123`;
  const e = uninstallEstate({ historicalReads: reads });
  e.stacks.clear();
  const files = new Map<string, { text: string; mode: number }>();
  const io = memoryNamesIo(files);
  const journal = targetsJournal(io, "/journal", scope, "stopped");
  const targets = Object.fromEntries(UNINSTALL_STACKS.map((n) => [n, n === "wardensec-edge" ? stack : null]));
  journal.approve(targets);
  stoppedApproval(io, "/journal", scope, targets).save(
    new Map(),
    [],
    [],
    rows.map(nameProof),
    { "wardensec-edge": await stackEvidence(() => Promise.resolve({ items: [], next: null })) },
    undefined,
    locked,
  );
  journal.record("wardensec-edge", stack);
  expect(writeNames(io, "/journal", { ...scope, read: "", rows }, e.clock(), { stopped: true })).toEqual({
    state: "written",
  });
  const queried: string[] = [];
  const transport = (request: Parameters<typeof e.transport>[0]) => {
    if (request.headers["x-amz-target"] !== "ResourceGroupsTaggingAPI_20170126.GetResources")
      return e.transport(request);
    const key = (JSON.parse(request.body.toString()) as { TagFilters: { Key: string }[] }).TagFilters[0]?.Key ?? "";
    queried.push(key);
    return Promise.resolve(jsonAnswer({ ResourceTagMappingList: rowsForKey(key) }));
  };
  const result = await footprint({ ...e, transport }, files);
  return { ...result, text: result.lines.join("\n"), queried };
}

const STOPPED_NAT = `arn:aws:ec2:${REGION}:${HUB_ACCOUNT}:natgateway/nat-06b77bf81b8794ca8`;
const natAvailable = {
  "ec2:DescribeNatGateways": (input: Record<string, unknown>) => ({
    NatGateways: [{ NatGatewayId: (input.NatGatewayIds as string[])[0], State: "available" }],
  }),
};

it("writes a retained bucket it could not verify to stderr and keeps the report on stdout", async () => {
  const authority = `wardensec-authority-${HUB_ACCOUNT}-abcd2345-g01`;
  const state = `wardensec-state-${HUB_ACCOUNT}-abcd2345`;
  const result = await stoppedFootprint(
    () => [],
    {
      "s3:ListBuckets": () => ({
        Buckets: [authority, state].map((Name) => ({ Name, CreationDate: new Date("2026-10-01T00:00:00Z") })),
      }),
      "s3:GetBucketTagging": (input) => {
        if (input.Bucket === authority) throw new SdkError("AccessDenied", 403);
        return { TagSet: [{ Key: "wardensec:install", Value: "abcd2345" }] };
      },
      "s3:ListObjectVersions": () => ({ IsTruncated: false }),
    },
    [],
    { authority, state },
  );
  expect(result.code, result.text).toBe(1);
  expect(result.err).toBe(
    `${authority}: removal or retention could not be verified (s3:GetBucketTagging answered AccessDenied). Run warden uninstall after checking it.\n`,
  );
  expect(result.out).not.toContain("removal or retention could not be verified");
  expect(result.out).toContain(`${state} is present and its locks have ended.`);
});

it("names the checked install in the scoped search and clean result, never the account-wide claim", async () => {
  const otherBucket = `arn:aws:s3:::wardensec-authority-${HUB_ACCOUNT}-efgh2345-g01`;
  const result = await stoppedFootprint(() => [
    { ResourceARN: otherBucket, Tags: [{ Key: "wardensec:install", Value: "efgh2345" }] },
  ]);
  expect(result.code, result.text).toBe(0);
  expect(result.text).toContain("for resources tagged with the removed install (abcd2345)");
  expect(result.text).toContain("no resource tagged with the removed install (abcd2345) is left");
  expect(result.text).not.toContain("no resource tagged with a Warden install is left");
  expect(result.text).not.toContain(otherBucket);
  expect(result.text).not.toContain("efgh2345-g01");
});

it("reports unresolved tag ownership as unchecked, and judges a value resolved by the second key", async () => {
  const missing = await stoppedFootprint(() => [{ ResourceARN: STOPPED_NAT, Tags: [] }], natAvailable);
  expect(missing.code, missing.text).toBe(1);
  expect(missing.text).toContain(STOPPED_NAT);
  expect(missing.text).toMatch(/^UNCHECKED/m);
  expect(missing.text).toContain("could not be checked");

  const resolved = await stoppedFootprint(
    (key) =>
      key === "wardensec:install"
        ? [{ ResourceARN: STOPPED_NAT, Tags: [{ Key: "wardensec:install", Value: "abcd2345" }] }]
        : [{ ResourceARN: STOPPED_NAT, Tags: [] }],
    natAvailable,
  );
  expect(resolved.code, resolved.text).toBe(1);
  expect(resolved.text).toContain(STOPPED_NAT);
  expect(resolved.text).toContain("Resources tagged with the removed install (abcd2345) are still present");
  expect(resolved.queried).toContain("wardensec:install-id");
  expect(resolved.queried).toContain("wardensec:install");

  const resolvedOther = await stoppedFootprint(
    (key) =>
      key === "wardensec:install"
        ? [{ ResourceARN: STOPPED_NAT, Tags: [{ Key: "wardensec:install", Value: "efgh2345" }] }]
        : [{ ResourceARN: STOPPED_NAT, Tags: [] }],
    natAvailable,
  );
  expect(resolvedOther.code, resolvedOther.text).toBe(0);
  expect(resolvedOther.text).not.toContain(STOPPED_NAT);
});

// Every value both searches return for one ARN is reconciled together: a match on either key puts the ARN in
// scope whatever the other key holds, and only observed values that are all valid ids of another install keep
// this verdict clean.
it.each([
  [
    "foreign install-id, matching install",
    { "wardensec:install-id": "efgh2345", "wardensec:install": "abcd2345" },
    1,
    "TAGGED",
  ],
  [
    "matching install-id, foreign install",
    { "wardensec:install-id": "abcd2345", "wardensec:install": "efgh2345" },
    1,
    "TAGGED",
  ],
  ["empty install-id, matching install", { "wardensec:install-id": "", "wardensec:install": "abcd2345" }, 1, "TAGGED"],
  ["no value on either key", {}, 1, "UNCHECKED"],
  ["matching install only", { "wardensec:install": "abcd2345" }, 1, "TAGGED"],
  ["foreign install only", { "wardensec:install": "efgh2345" }, 0, "absent"],
] as const)("reconciles both install tag values for one resource: %s", async (_name, values, code, label) => {
  const tags = Object.entries(values).map(([Key, Value]) => ({ Key, Value }));
  const result = await stoppedFootprint(() => [{ ResourceARN: STOPPED_NAT, Tags: tags }], natAvailable);
  expect(result.code, result.text).toBe(code);
  if (label === "absent") expect(result.text).not.toContain(STOPPED_NAT);
  else {
    expect(result.text).toContain(STOPPED_NAT);
    expect(result.text).toMatch(new RegExp(`^${label}`, "m"));
  }
});

it("cannot prove another install from an empty tag value alone", async () => {
  const result = await stoppedFootprint(
    (key) =>
      key === "wardensec:install"
        ? [{ ResourceARN: STOPPED_NAT, Tags: [{ Key: "wardensec:install", Value: "" }] }]
        : [],
    natAvailable,
  );
  expect(result.code, result.text).toBe(1);
  expect(result.text).toContain(STOPPED_NAT);
  expect(result.text).toMatch(/^UNCHECKED/m);
});

// Where the index resolves nothing for a bucket, its own tag read is judged under both install keys: a match on
// either is a leftover, and only a proven other install (or a gone bucket) leaves this verdict clean.
it.each([
  ["install-id matches", [{ Key: "wardensec:install-id", Value: "abcd2345" }], 1, "TAGGED"],
  ["install matches", [{ Key: "wardensec:install", Value: "abcd2345" }], 1, "TAGGED"],
  [
    "the keys conflict on this install",
    [
      { Key: "wardensec:install-id", Value: "abcd2345" },
      { Key: "wardensec:install", Value: "efgh2345" },
    ],
    1,
    "TAGGED",
  ],
  ["no install tag on the bucket", [], 0, "absent"],
  ["a blank install value on the bucket", [{ Key: "wardensec:install-id", Value: "" }], 1, "UNCHECKED"],
  [
    "a foreign id beside a blank value",
    [
      { Key: "wardensec:install-id", Value: "" },
      { Key: "wardensec:install", Value: "efgh2345" },
    ],
    1,
    "UNCHECKED",
  ],
  [
    "another install on both keys",
    [
      { Key: "wardensec:install-id", Value: "efgh2345" },
      { Key: "wardensec:install", Value: "efgh2345" },
    ],
    0,
    "absent",
  ],
] as const)("judges a bucket's own tags under both keys: %s", async (_name, tagSet, code, label) => {
  const bucket = `arn:aws:s3:::wardensec-authority-${HUB_ACCOUNT}-abcd2345-g01`;
  const result = await stoppedFootprint(
    (key) => (key === "wardensec:install-id" ? [{ ResourceARN: bucket, Tags: [] }] : []),
    { "s3:GetBucketTagging": () => ({ TagSet: [...tagSet] }) },
  );
  expect(result.code, result.text).toBe(code);
  if (label === "absent") expect(result.text).not.toContain(bucket);
  else {
    expect(result.text).toContain(bucket);
    expect(result.text).toMatch(new RegExp(`^${label}`, "m"));
  }
});

it("leaves a bucket unchecked when its own tag read is denied", async () => {
  const bucket = `arn:aws:s3:::wardensec-authority-${HUB_ACCOUNT}-abcd2345-g01`;
  const result = await stoppedFootprint(
    (key) => (key === "wardensec:install-id" ? [{ ResourceARN: bucket, Tags: [] }] : []),
    {
      "s3:GetBucketTagging": () => {
        throw new SdkError("AccessDenied", 403);
      },
    },
  );
  expect(result.code, result.text).toBe(1);
  expect(result.text).toContain(bucket);
  expect(result.text).toMatch(/^UNCHECKED/m);
});

it("asks for read access instead of uninstall when every leftover row is unread, and separates a mixed set", async () => {
  const denied = {
    "ec2:DescribeNatGateways": () => {
      throw new SdkError("UnauthorizedOperation", 403);
    },
  };
  const unreadOnly = await stoppedFootprint(
    () => [{ ResourceARN: STOPPED_NAT, Tags: [{ Key: "wardensec:install", Value: "abcd2345" }] }],
    denied,
  );
  expect(unreadOnly.code, unreadOnly.text).toBe(1);
  expect(unreadOnly.text).toContain(STOPPED_NAT);
  expect(unreadOnly.text).toContain("could not be checked below. Restore read access");
  expect(unreadOnly.text).toContain("warden footprint --after-uninstall again");
  expect(unreadOnly.text).not.toContain("are still present");
  expect(unreadOnly.text).not.toContain("Run warden uninstall");
  expect(unreadOnly.text).toContain(
    "After uninstall: 0 confirmed tagged resources left in this Region; 0 kept; 1 could not be checked; 0 are AWS's records of deleted resources.",
  );
  expect(unreadOnly.text).not.toContain("1 tagged resource left");

  const secondNat = `arn:aws:ec2:${REGION}:${HUB_ACCOUNT}:natgateway/nat-06b77bf81b8794ca9`;
  const mixedReads = {
    "ec2:DescribeNatGateways": (input: Record<string, unknown>) => {
      const id = (input.NatGatewayIds as string[])[0] as string;
      if (id.endsWith("a9")) throw new SdkError("UnauthorizedOperation", 403);
      return { NatGateways: [{ NatGatewayId: id, State: "available" }] };
    },
  };
  const mixed = await stoppedFootprint(
    () => [
      { ResourceARN: STOPPED_NAT, Tags: [{ Key: "wardensec:install", Value: "abcd2345" }] },
      { ResourceARN: secondNat, Tags: [{ Key: "wardensec:install", Value: "abcd2345" }] },
    ],
    mixedReads,
  );
  expect(mixed.code, mixed.text).toBe(1);
  expect(mixed.text).toContain("Confirmed resources tagged with the removed install (abcd2345) are still present");
  expect(mixed.text).toContain("remove the confirmed leftovers");
  expect(mixed.text).toContain("could not be checked below. Restore read access");
  expect(mixed.text).toContain(STOPPED_NAT);
  expect(mixed.text).toContain(secondNat);
  expect(mixed.text).toContain(
    "After uninstall: 1 confirmed tagged resource left in this Region; 0 kept; 1 could not be checked; 0 are AWS's records of deleted resources.",
  );

  const deleted = await stoppedFootprint(
    () => [{ ResourceARN: STOPPED_NAT, Tags: [{ Key: "wardensec:install", Value: "abcd2345" }] }],
    {
      "ec2:DescribeNatGateways": (input: Record<string, unknown>) => ({
        NatGateways: [{ NatGatewayId: (input.NatGatewayIds as string[])[0], State: "deleted" }],
      }),
    },
  );
  expect(deleted.code, deleted.text).toBe(0);
  expect(deleted.text).toMatch(/^AWS-RECORD/m);
  expect(deleted.text).toContain(
    "After uninstall: 0 confirmed tagged resources left in this Region; 0 kept; 0 could not be checked; 1 is AWS's record of deleted resources.",
  );
});

it("checks the stopped install beside a signed removal and preserves its failure", async () => {
  const install = "abcd2345";
  const scope = { install, account: HUB_ACCOUNT, region: REGION, partition: "aws", deployRoleSuffix: "V2" as const };
  const stack = `arn:aws:cloudformation:${REGION}:${HUB_ACCOUNT}:stack/wardensec-edge/00000000-0000-0000-0000-000000000123`;
  // The gateway answers only a stopped search: the wardensec:install query with no values, or one naming this
  // install. A query restricted to the signed install never returns it, so only the stopped search's own exit
  // code can fail this footprint, and the empty control proves the signed search alone passes.
  const build = async (withGateway: boolean) => {
    const e = uninstallEstate({ historicalReads: natAvailable });
    const files = new Map<string, { text: string; mode: number }>();
    expect((await run(e, files)).r.exit).toBe(0);
    const signedId = e.inventory.install_id;
    const io = memoryNamesIo(files);
    const journal = targetsJournal(io, "/journal", scope, "stopped");
    const targets = Object.fromEntries(UNINSTALL_STACKS.map((n) => [n, n === "wardensec-edge" ? stack : null]));
    journal.approve(targets);
    stoppedApproval(io, "/journal", scope, targets).save(new Map(), [], [], [], {
      "wardensec-edge": await stackEvidence(() => Promise.resolve({ items: [], next: null })),
    });
    journal.record("wardensec-edge", stack);
    expect(writeNames(io, "/journal", { ...scope, read: "", rows: [] }, e.clock(), { stopped: true })).toEqual({
      state: "written",
    });
    const filters: { Key: string; Values?: string[] }[] = [];
    const transport = async (request: Parameters<typeof e.transport>[0]) => {
      const answer = await e.transport(request);
      if (request.headers["x-amz-target"] !== "ResourceGroupsTaggingAPI_20170126.GetResources") return answer;
      const parsed = JSON.parse(request.body.toString()) as { TagFilters: { Key: string; Values?: string[] }[] };
      filters.push(...parsed.TagFilters);
      const filter = parsed.TagFilters[0];
      const values = filter?.Values ?? [];
      const stoppedQuery = filter?.Key === "wardensec:install" && (values.length === 0 || values.includes(install));
      if (!withGateway || !stoppedQuery) return answer;
      const body = JSON.parse(answer.body.toString()) as { ResourceTagMappingList?: TagRow[] };
      return jsonAnswer({
        ResourceTagMappingList: [
          ...(body.ResourceTagMappingList ?? []),
          { ResourceARN: STOPPED_NAT, Tags: [{ Key: "wardensec:install", Value: install }] },
        ],
      });
    };
    const result = await footprint({ ...e, transport }, files);
    return { ...result, text: result.lines.join("\n"), filters, signedId };
  };

  const live = await build(true);
  expect(live.code, live.text).toBe(1);
  expect(live.text.split(STOPPED_NAT)).toHaveLength(2);
  expect(live.text).toContain(`Searching for install ${live.signedId}`);
  expect(live.text).toContain(`removed install (${install})`);
  for (const key of ["wardensec:install-id", "wardensec:install"]) {
    expect(
      live.filters.some((f) => f.Key === key && (f.Values ?? []).includes(live.signedId)),
      JSON.stringify(live.filters),
    ).toBe(true);
    expect(
      live.filters.some((f) => f.Key === key && (f.Values ?? []).length === 0),
      JSON.stringify(live.filters),
    ).toBe(true);
  }

  const empty = await build(false);
  expect(empty.code, empty.text).toBe(0);
  expect(empty.text).toContain(`removed install (${install})`);
});

it("requires the signed removal completion receipts and the approved role generation", async () => {
  const e = estate("eks");
  const files = new Map<string, { text: string; mode: number }>();
  expect((await run(e, files)).r.exit).toBe(0);
  const dir = `/journal/${e.inventory.install_id}`;
  const hub = `${dir}/uninstall-complete-wardensec-hub`;
  expect(files.has(hub)).toBe(true);
  for (const [path, file] of files) {
    if (!/\/uninstall-(targets$|complete-)/.test(path)) continue;
    const receipt = JSON.parse(file.text);
    receipt.scope.deployRoleSuffix = "V2";
    files.set(path, { ...file, text: JSON.stringify(receipt) });
  }
  const after = await footprint(e, files);
  expect(after.code, after.lines.join("\n")).toBe(0);
  // A removal resumed after the hub was gone recorded its later stacks without the role generation.
  const base = `${dir}/uninstall-complete-wardensec-base`;
  const receipt = JSON.parse(files.get(base)?.text ?? "{}");
  const { deployRoleSuffix, ...scope } = receipt.scope;
  expect(deployRoleSuffix).toBe("V2");
  const withReceipt = (value: unknown) => new Map(files).set(base, { text: JSON.stringify(value), mode: 0o600 });
  const resumed = await footprint(e, withReceipt({ ...receipt, scope }));
  expect(resumed.code, resumed.lines.join("\n")).toBe(0);
  for (const other of [
    { ...receipt, scope: { ...scope, install: "zzzzzzzz" } },
    { ...receipt, scope: { ...scope, account: "222222222222" } },
    { ...receipt, scope: { ...scope, deployRoleSuffix: "V3" } },
    { ...receipt, scope: { ...scope, note: "extra" } },
    { ...receipt, scope, id: receipt.id.replace(/.$/, "9") },
    { ...receipt, scope, token: "wardensec-remove-000000000000000000000000" },
  ]) {
    const refused = await footprint(e, withReceipt(other));
    expect(refused.code, JSON.stringify(other)).toBe(1);
    expect(refused.err).toContain("AFTER_UNINSTALL_JOURNAL");
    expect(refused.out).toBe("");
  }
  const approval = JSON.parse(files.get(`${dir}/uninstall-approval`)?.text ?? "{}");
  for (const path of [hub, `${dir}/uninstall-${approval.run}-step-2`]) {
    const partial = new Map(files);
    expect(partial.delete(path), path).toBe(true);
    const incomplete = await footprint(e, partial);
    expect(incomplete.code).toBe(1);
    expect(incomplete.err).toContain("AFTER_UNINSTALL_JOURNAL");
    expect(incomplete.out).toBe("");
    expect(count(incomplete.lines)).toBeUndefined();
  }
});

it("reports the same authority version evidence in signed removal and after-uninstall footprint", async () => {
  const retained = { Key: "r/000000000000.json", VersionId: "kept-v1" };
  const e = uninstallEstate({
    keptAuthorityVersions: () => ({ IsTruncated: false, Versions: [retained] }),
    historicalReads: {
      "s3:GetObjectRetention": ({ VersionId }) => {
        expect(e.stacks.has("wardensec-hub")).toBe(false);
        expect(VersionId).toBe(retained.VersionId);
        return { Retention: { Mode: "GOVERNANCE", RetainUntilDate: "2036-11-30T09:00:00.000Z" } };
      },
      "s3:GetObjectLegalHold": ({ VersionId }) => {
        expect(e.stacks.has("wardensec-hub")).toBe(false);
        expect(VersionId).toBe(retained.VersionId);
        return { LegalHold: { Status: "ON" } };
      },
    },
  });
  const files = new Map<string, { text: string; mode: number }>();
  const removal = await run(e, files);
  expect(removal.r.exit, removal.printed.join("\n")).toBe(0);
  const after = await footprint(e, files);
  for (const lines of [removal.printed, after.lines]) {
    expect(lines).toContain(
      'Object "r/000000000000.json", version "kept-v1" is not protected by an active compliance lock.',
    );
    expect(lines).toContain('Object "r/000000000000.json", version "kept-v1" has a legal hold.');
    expect(lines.join("\n")).toContain("Your account's IAM rules then decide who can read it or add versions.");
  }
});

it.each(["long listing", "interrupted listing", "empty page then missing bucket", "denied legal hold"])(
  "reports a %s consistently in signed removal and after-uninstall footprint",
  async (fault) => {
    const expiry = "2036-11-30T09:00:00.000Z";
    const e = uninstallEstate({
      keptAuthorityVersions: ({ KeyMarker }) => {
        const page = typeof KeyMarker === "string" ? Number(KeyMarker.slice("record-".length)) : 1;
        if (fault === "interrupted listing" && page === 2) throw new SdkError("AccessDenied", 403);
        if (fault === "empty page then missing bucket" && page === 2) throw new SdkError("NoSuchBucket", 404);
        const more =
          (fault === "long listing" && page < 21) ||
          fault === "interrupted listing" ||
          fault === "empty page then missing bucket";
        return {
          IsTruncated: more,
          ...(more
            ? { NextKeyMarker: `record-${String(page + 1).padStart(2, "0")}`, NextVersionIdMarker: String(page + 1) }
            : {}),
          Versions: (fault === "long listing" ? [page] : fault === "empty page then missing bucket" ? [] : [1, 2]).map(
            (id) => ({
              Key: `record-${fault === "long listing" || fault === "interrupted listing" ? String(id).padStart(2, "0") : id}`,
              VersionId: String(id),
            }),
          ),
        };
      },
      historicalReads: {
        "s3:GetObjectRetention": ({ VersionId }) => ({
          Retention: {
            Mode: "COMPLIANCE",
            RetainUntilDate: fault === "long listing" && VersionId === "21" ? expiry : "2037-11-30T09:00:00.000Z",
          },
        }),
        "s3:GetObjectLegalHold": ({ VersionId }) => {
          if (fault === "denied legal hold" && VersionId === "2") throw new SdkError("AccessDenied", 403);
          return { LegalHold: { Status: "OFF" } };
        },
      },
    });
    const files = new Map<string, { text: string; mode: number }>();
    const removal = await run(e, files);
    expect(removal.r.exit, removal.printed.join("\n")).toBe(0);
    const after = await footprint(e, files);
    for (const lines of [removal.printed, after.lines]) {
      if (fault === "long listing") {
        expect(lines).toContain(
          `Object Lock protects all kept versions from deletion or changes until at least ${expiry}.`,
        );
      } else if (fault === "interrupted listing" || fault === "empty page then missing bucket") {
        expect(lines.join("\n")).toContain(
          `The version listing is incomplete. Object versions read before it stopped: ${fault === "interrupted listing" ? 2 : 0}. No version lock records were fully read.`,
        );
        expect(lines.join("\n")).not.toContain("protects all kept versions");
      } else {
        expect(lines).toContain('Object "record-2", version "2": legal hold could not be read.');
        expect(lines).toContain(
          "1 object versions read, 1 with an active compliance lock. 1 object versions could not be read completely.",
        );
        expect(lines.join("\n")).not.toContain("protects all kept versions");
      }
    }
  },
);

describe.each(["eks", "ecs"] as const)("the final search of a %s uninstall", (hosting) => {
  it("passes on Defend's scheduled key and the deleted NAT gateway and peering connection, and says what they are", async () => {
    const e = estate(hosting);
    const files = new Map<string, { text: string; mode: number }>();
    const { r, printed, progress } = await run(e, files);
    expect(r, printed.join("\n")).toEqual({ exit: 0, code: null });
    const proofStep = progress?.steps.find((s) => s.action === "after_uninstall_proof");
    expect(printed).toContain(`Step ${proofStep?.n} finished.`);
    expect(proofStep?.status).toBe("done");
    expect(progress?.state).toBe("done");
    // The three are counted as AWS's records, beside the survivors, and listed under the count with what was read.
    // Beside the three: the secrets key the uninstall scheduled itself; on ECS also the cluster's INACTIVE record, the
    // The administrator has removed every retained task revision. The endpoint and secret still have provider records.
    const records = hosting === "eks" ? 4 : 7;
    const left = progress?.proof?.left ?? 0;
    expect(progress?.proof?.stray).toBe(0);
    expect(count(printed)).toBe(
      `After uninstall: ${left} left; 0 of them should not be there; ${records} are AWS's records of deleted resources.`,
    );
    const at = printed.indexOf(RECORDS_LINE);
    expect(at).toBeGreaterThan(printed.indexOf(count(printed) ?? ""));
    const under = printed.slice(at + 1, at + 1 + Math.min(records, 20));
    expect(under.every((l) => l.startsWith(`  ${HUB_ACCOUNT}/‹${REGION}› ‹arn:aws:`))).toBe(true);
    expect(under).toContain(
      `  ${HUB_ACCOUNT}/‹${REGION}› ‹${KEY}›: PendingDeletion, AWS deletes it after 2026-11-22 10:00 UTC`,
    );
    expect(under).toContain(`  ${HUB_ACCOUNT}/‹${REGION}› ‹${NAT}›: deleted`);
    expect(under).toContain(`  ${HUB_ACCOUNT}/‹${REGION}› ‹${PCX}›: deleted`);
    expect(under.some((l) => l.includes(":key/4adacf4c-") && l.includes("PendingDeletion, AWS deletes it after"))).toBe(
      true,
    );
    expect(printed[at + 1 + records]).not.toMatch(/^ {2}\d{12}\//);
    if (hosting === "ecs") {
      expect(printed.some((l) => l.includes(":cluster/wardensec›: INACTIVE"))).toBe(true);
      expect(under.some((l) => l.includes(":task-definition/"))).toBe(false);
      expect(printed.some((l) => /:secret:.*›: deleted, AWS deletes it after /.test(l))).toBe(true);
    }
    expect(printed.some((l) => l.startsWith("Left:") || l.includes("should not be there."))).toBe(false);
    expect(printed.some((l) => l.includes("unexpected resources"))).toBe(false);
    // Then the end: finished, what stays, and the scheduled key with its date among what stays for a time.
    const end = printed.slice(printed.indexOf("Uninstall finished."));
    if (hosting === "ecs") {
      expect(end[1]).toBe(
        "The removal session confirmed that every writer stopped at 2026-10-23T10:00:45.000Z. Removal attempts: 1.",
      );
    }
    expect(end[hosting === "ecs" ? 2 : 1]).toBe("What stays, and why:");
    expect(end).toContain(
      `  ‹${KEY}› in ${HUB_ACCOUNT}/${REGION}: scheduled for deletion; AWS deletes it after 2026-11-22 10:00 UTC. Until then it cannot be used, and an administrator could still cancel the deletion.`,
    );
    expect(end.some((l) => l.includes(NAT))).toBe(false);
    // `warden footprint --after-uninstall` says the same classes, with the same count.
    const after = await footprint(e, files);
    expect(after.code, after.lines.join("\n")).toBe(0);
    expect(after.lines).toContain(count(printed));
    expect(after.lines).toContain(`AWS-RECORD: ${RECORDS_LINE}`);
    for (const [arn, words] of [
      [KEY, "PendingDeletion, AWS deletes it after 2026-11-22 10:00 UTC"],
      [NAT, "deleted"],
      [PCX, "deleted"],
    ] as const)
      expect(
        unwrapped(after.lines).some(
          (l) => /^AWS-RECORD {2}/.test(l) && l.endsWith(`: ${words}`) && l.includes(arn.slice(0, 30)),
        ),
      ).toBe(true);
    expect(after.lines.some((l) => l.startsWith("SHOULD-NOT") || l.startsWith("UNCHECKED"))).toBe(false);
    const narrow = await footprint(e, files, 56);
    expect(narrow.code).toBe(0);
    expect(narrow.lines[0]).toMatch(/^Searching for install /);
    expect(narrow.lines[0]?.length).toBeLessThanOrEqual(56);
    expect(narrow.lines.flatMap((line) => line.split(/\s+/))).toContain(`‹${NAT}›:`);
  });

  it("says that this search cannot find decoys", async () => {
    const e = estate(hosting);
    const files = new Map<string, { text: string; mode: number }>();
    expect((await run(e, files)).r.exit).toBe(0);
    const checked = await footprint(e, files);
    expect(checked.code, checked.lines.join("\n")).toBe(0);
    expect(checked.lines.join(" ").replace(/\s+/g, " ")).toContain(
      "Decoys carry no Warden tag, so this search cannot find them. If this install made any, remove them with the identifiers shown at creation.",
    );
  });

  it("names every further kind in its deleted state as AWS's record, and passes", async () => {
    const e = estate(hosting, { further: true });
    const { r, printed, progress } = await run(e);
    expect(r, printed.join("\n")).toEqual({ exit: 0, code: null });
    expect(progress?.proof?.stray).toBe(0);
    for (const [arn, state] of [
      [INSTANCE, "terminated"],
      [VOLUME, "deleted"],
      [ENDPOINT, "deleted"],
      [PROFILE, "Canceled"],
      [STACK, "DELETE_COMPLETE"],
    ])
      expect(printed, arn).toContain(`  ${HUB_ACCOUNT}/‹${REGION}› ‹${arn}›: ${state}`);
    const records = hosting === "eks" ? 9 : 12;
    expect(count(printed)).toMatch(
      new RegExp(`; 0 of them should not be there; ${records} are AWS's records of deleted resources\\.$`),
    );
    // The list under the count is cut at twenty, and says so.
    const at = printed.indexOf(RECORDS_LINE);
    expect(printed.slice(at + 1).findIndex((l) => !l.startsWith(`  ${HUB_ACCOUNT}/`))).toBe(Math.min(records, 20));
    if (records > 20) expect(printed[at + 21]).toBe(`Showing the first 20 of ${records}.`);
    expect(printed).toContain("Uninstall finished.");
  });

  it("fails on a NAT gateway that is still available: a leftover, as before", async () => {
    const e = estate(hosting, { nat: "available" });
    const files = new Map<string, { text: string; mode: number }>();
    const { r, printed, progress } = await run(e, files);
    expect(r).toEqual({ exit: 1, code: "UNINSTALL_PROOF_FAILED" });
    expect(progress?.state).toBe("proof_failed");
    expect(progress?.proof?.stray).toBe(1);
    expect(count(printed)).toMatch(/^After uninstall: \d+ left; 1 of them should not be there; \d+ are AWS's records/);
    expect(printed).toContain(`Left: ${HUB_ACCOUNT}/‹${REGION}› ‹${NAT}›`);
    expect(printed.some((l) => l.includes("the tag search found unexpected resources"))).toBe(true);
    expect(printed).not.toContain("Uninstall finished.");
    const after = await footprint(e, files);
    expect(after.code).toBe(1);
    expect(after.lines.filter((l) => l.startsWith("SHOULD-NOT"))).toHaveLength(1);
    expect(after.lines).toContain(count(printed));
  });

  it("fails on a state it could not read, says which, and how to read it: never a guess", async () => {
    for (const refused of [{ nat: "denied" as const }, { key: "denied" as const }]) {
      const e = estate(hosting, refused);
      const files = new Map<string, { text: string; mode: number }>();
      const { r, printed, progress } = await run(e, files);
      expect(r).toEqual({ exit: 1, code: "UNINSTALL_PROOF_NOT_READ" });
      expect(progress).toMatchObject({ state: "proof_not_read", proof: null });
      expect(printed.find((l) => l.startsWith("Tag search:"))).toMatch(
        /^Tag search: \d+ left; 0 of them should not be there; 1 could not be checked; \d+ are AWS's records/,
      );
      const command =
        refused.nat === "denied"
          ? `aws ec2 describe-nat-gateways --region ${REGION} --nat-gateway-ids nat-06b77bf81b8794ca8`
          : `aws kms describe-key --region ${REGION} --key-id ${KEY}`;
      const arn = refused.nat === "denied" ? NAT : KEY;
      expect(printed).toContain(
        `Could not be checked: ${HUB_ACCOUNT}/‹${REGION}› ‹${arn}›: its state could not be read. Read it with: ${command}`,
      );
      expect(printed.some((l) => l.includes("could not be read. Run warden footprint --after-uninstall"))).toBe(true);
      expect(printed.some((l) => l.startsWith("Left:"))).toBe(false);
      expect(printed).not.toContain("Uninstall finished.");
      const after = await footprint(e, files);
      expect(after.code).toBe(1);
      expect(unwrapped(after.lines).some((l) => l.startsWith("UNCHECKED") && l.endsWith(command))).toBe(true);
      expect(after.lines.some((l) => l.startsWith("SHOULD-NOT"))).toBe(false);
    }
  });
});

it.each([false, true])(
  "uses the founder's signed removal receipt at the terminal and on a fresh footprint read (tampered %s)",
  async (tampered) => {
    const initial = uninstallEstate({ ecs: {} });
    const installId = initial.inventory.install_id;
    const baseline = await captureSharedBaseline(
      {
        account: HUB_ACCOUNT,
        installId,
        region: REGION,
        hosting: "ecs",
        schemaVersion: 1,
        capturedAt: "2026-10-01T00:00:00.000Z",
      },
      [{ kind: "log-policy", id: "wardensec-log-delivery" }],
      () => Promise.resolve(null),
    );
    const receipt = await foundingBaseline(baseline, initial.stackIdOf("wardensec-hub"), () =>
      Promise.resolve({ Statement: [{ Sid: "WardensecLogDelivery" }] }),
    );
    const e = uninstallEstate({ ecs: {}, sharedNote: receipt.note });
    const files = new Map([
      [
        join("/journal", baselineFile(installId)),
        { text: tampered ? receipt.text.replace("Wardensec", "Xardensec") : receipt.text, mode: 0o600 },
      ],
    ]);
    const { r, printed } = await run(e, files);
    if (tampered) {
      expect(r.exit).toBe(1);
      expect(printed.join(" ")).toContain("could not be verified against");
      expect(e.calls.some((c) => c.action === "DeleteStack")).toBe(false);
      return;
    }
    expect(r.exit, printed.slice(-6).join(" ")).toBe(0);
    expect(printed.join(" ")).toContain("restored to signed pre-install baseline: log-policy:wardensec-log-delivery");
    const after = await footprint(e, files);
    expect(after.code, after.lines.slice(-6).join(" ")).toBe(0);
    expect(after.lines.join(" ")).toContain(
      "log-policy:wardensec-log-delivery unchanged (matches signed pre-install baseline)",
    );
    expect(after.lines.join(" ")).not.toContain("Not captured before install");
  },
);

async function sharedEstate(kind: "namespace" | "security-group" | "log-policy", mode = "normal") {
  const ecs = mode === "no lock";
  const initial = uninstallEstate(ecs ? { ecs: {} } : {});
  const installId = initial.inventory.install_id;
  const uid = "00000000-0000-0000-0000-000000000001";
  const id = kind === "namespace" ? "prod" : kind === "security-group" ? "sg-12345678" : "wardensec-log-delivery";
  const before: JsonValue =
    kind === "namespace"
      ? { uid, labels: {}, annotations: {} }
      : kind === "security-group"
        ? { ingress: [], egress: [] }
        : null;
  const installed: JsonValue =
    kind === "namespace"
      ? { uid, labels: { "wardensec.ai/install-id": installId }, annotations: {} }
      : kind === "security-group"
        ? { ingress: [{ IpProtocol: "tcp", FromPort: 443, ToPort: 443 }], egress: [] }
        : { Statement: [{ Sid: "WardensecLogDelivery" }] };
  const baseline = await captureSharedBaseline(
    {
      account: HUB_ACCOUNT,
      installId,
      region: REGION,
      hosting: ecs ? "ecs" : "eks",
      schemaVersion: 1,
      capturedAt: "2026-10-01T00:00:00.000Z",
    },
    [{ kind, id }],
    () => Promise.resolve(before),
  );
  const receipt = await foundingBaseline(baseline, initial.stackIdOf("wardensec-hub"), () =>
    Promise.resolve(installed),
  );
  const e = uninstallEstate({
    ...(mode === "no lock" ? { ecs: {} } : {}),
    sharedNote:
      mode === "ordinary" ? "Retire this installation" : mode === "spaces" ? "  " + receipt.note + " " : receipt.note,
    noRetentionHeaders: mode === "no lock",
    denyRead: (action, input) => mode === "transient" && action === "GetObject" && String(input.Key).startsWith("r/"),
    historicalReads: {
      "ec2:DescribeSecurityGroups": () => ({
        SecurityGroups: [
          {
            GroupId: id,
            IpPermissions: [{ IpProtocol: "tcp", FromPort: 8443, ToPort: 8443 }],
            IpPermissionsEgress: [],
          },
        ],
      }),
      "eks:DescribeCluster": () => ({
        cluster: {
          arn: "arn:aws:eks:us-east-1:" + HUB_ACCOUNT + ":cluster/prod",
          endpoint: "https://cluster.example.test",
          certificateAuthority: { data: "fixture" },
        },
      }),
    },
  });
  const files = new Map([[join("/journal", baselineFile(installId)), { text: receipt.text, mode: 0o600 }]]);
  return { e, files, installId, uid };
}
it.each([false, true])(
  "holds first-run retirement before a customer security group edit can be lost (skip %s)",
  async (skipRestoration) => {
    const { e, files } = await sharedEstate("security-group");
    const { r, printed } = await run(e, files, { skipRestoration });
    expect(r.exit).toBe(1);
    expect(printed.join(" ")).toContain("SharedSettingChanged");
    expect(printed.join(" ")).toContain("warden footprint --after-uninstall");
    expect(e.stacks.has("wardensec-hub")).toBe(true);
    expect(e.retireCalls.some((c) => c.step === "stacks")).toBe(false);
    expect(e.calls.some((c) => c.action === "DeleteStack" && String(c.input.StackName).includes("wardensec-hub"))).toBe(
      false,
    );
  },
);
it.each(["allowed", "denied", "unreachable"] as const)(
  "first-run EKS restores and reads the namespace or gives a manual handoff when %s",
  async (access) => {
    const { e, files, installId, uid } = await sharedEstate("namespace");
    let object = {
      apiVersion: "v1",
      kind: "Namespace",
      metadata: {
        name: "wardensec",
        uid,
        resourceVersion: "73",
        labels: { "wardensec.ai/install-id": installId, "customer.test/name": "keep" },
      },
    };
    const events: string[] = [];
    const client = new KubeClient({
      host: "cluster.example.test",
      token: () => Promise.resolve("fixture"),
      transport: async (req) => {
        await Promise.resolve();
        events.push(req.method);
        if (access === "unreachable") throw new Error("offline");
        if (req.method === "PUT") {
          if (access === "denied") return jsonAnswer({}, 403);
          object = JSON.parse(req.body.toString());
        }
        return jsonAnswer(object);
      },
    });
    const spy = vi.spyOn(kubeApply, "installerKubeClient").mockReturnValue(client);
    try {
      const { r, printed } = await run(e, files);
      expect(r.exit, printed.slice(-8).join(" ")).toBe(0);
      expect(e.stacks.has("wardensec-hub")).toBe(false);
      if (access === "allowed") {
        expect(events.slice(0, 3)).toEqual(["GET", "PUT", "GET"]);
        expect(object.metadata).toEqual({
          annotations: {},
          uid,
          name: "wardensec",
          resourceVersion: "73",
          labels: { "customer.test/name": "keep" },
        });
      } else {
        expect(printed.join(" ")).toContain("kubectl get namespace wardensec -o json");
        expect(printed.join(" ")).toContain("not restored");
        expect(object.metadata.labels["wardensec.ai/install-id"]).toBe(installId);
      }
    } finally {
      spy.mockRestore();
    }
  },
);
it.each([false, true])(
  "folds the real authority before holding a missing signed baseline (skip %s)",
  async (skipRestoration) => {
    const { e } = await sharedEstate("log-policy");
    const clock = vi.spyOn(Date, "now").mockImplementation(() => e.clock());
    try {
      const { r, printed } = await run(e, new Map(), { real: true, skipRestoration });
      expect(e.calls.some((c) => c.action === "ListRoleTags")).toBe(true);
      expect(e.calls.some((c) => c.action === "GetObject" && c.input.Key === "r/000000000001.json")).toBe(true);
      expect(r.exit, printed.slice(-8).join(" ")).toBe(skipRestoration ? 0 : 1);
      expect(printed.join(" ")).toContain(
        skipRestoration ? "Shared settings restoration skipped" : "warden uninstall --skip-restoration",
      );
      expect(e.stacks.has("wardensec-hub")).toBe(!skipRestoration);
      if (!skipRestoration) expect(e.calls.some((c) => c.action === "DeleteStack")).toBe(false);
    } finally {
      clock.mockRestore();
    }
  },
);
it.each(["ordinary", "spaces", "transient", "no lock"])(
  "explains receipt handling during signed removal with %s evidence",
  async (mode) => {
    const { e, files } = await sharedEstate("log-policy", mode);
    const { r, printed } = await run(e, files);
    const text = printed.join(" ");
    if (mode === "transient" || mode === "no lock") {
      expect(r.exit).toBe(1);
      expect(text).toContain(mode === "no lock" ? "s3:GetObjectRetention" : "could not read the signed records");
      expect(text).toContain("warden uninstall --skip-restoration");
    } else {
      expect(r.exit, text.slice(-600)).toBe(0);
      expect(text).toContain(
        mode === "ordinary" ? "does not include a shared settings receipt" : "restored to signed pre-install baseline",
      );
    }
  },
);

it("gives the retained lock permission on footprint and permits explicit ordinary resume", async () => {
  const { e, files } = await sharedEstate("log-policy", "no lock");
  expect((await run(e, files)).r.exit).toBe(1);
  const after = await footprint(e, files);
  expect(after.code).toBe(1);
  expect(after.lines.join(" ")).toContain("s3:GetObjectRetention");
  const resumed = await run(e, files, { skipRestoration: true });
  expect(resumed.r.exit, resumed.printed.slice(-4).join(" ")).toBe(0);
  expect(resumed.printed.join(" ")).toContain("Shared settings restoration skipped");
});

const addonArn = (cluster: string) =>
  `arn:aws:eks:${REGION}:${HUB_ACCOUNT}:addon/${cluster}/eks-pod-identity-agent/00000000-0000-4000-8000-00000000000b`;

/** An install whose applier bucket policies refuse everyone but the custodian, or `answer` otherwise. */
function protectedApplier(hosting: string, answer: () => SdkError = () => new SdkError("AccessDenied", 403)) {
  const install = "q2r3s4t5";
  const expected = [
    ...expectedRows({ defend: false, members: false, chart: false, ecs: hosting === "ecs" }),
    ...expectedFromTemplate({
      template: "applier",
      stack: "wardensec-applier",
      place: HUB,
      body: templateBody("applier"),
    }),
  ];
  const inv = buildInventory({
    install_id: install,
    at: "2026-10-20T08:00:00.000Z",
    release: "v1.4.0",
    expected,
    live: liveOf(expected),
    model_ceiling_day_usd: 5,
  }).inventory;
  const artifacts = `wardensec-templates-${HUB_ACCOUNT}-${REGION}-${install}`;
  const journal = `wardensec-apply-${HUB_ACCOUNT}-${REGION}-${install}`;
  const provider = `arn:aws:iam::${HUB_ACCOUNT}:oidc-provider/oidc.eks.${REGION}.amazonaws.com/id/1234`;
  const ids = new Map([
    ["DeploymentArtifacts", artifacts],
    ["DeploymentArtifactCustody", artifacts],
    ["ApplierJournal", journal],
    ["ApplierJournalCustody", journal],
    ["PodIdentityAgent", "prod|eks-pod-identity-agent"],
    ["OidcProvider", provider],
  ]);
  const tags = [
    `arn:aws:s3:::${artifacts}`,
    `arn:aws:s3:::${journal}`,
    ...(hosting === "eks" ? [addonArn("prod"), provider] : []),
  ];
  for (const row of inv.rows.filter((r) => ids.has(r.name))) expect(row.uninstall, row.name).toBe("keeper_task");
  const denied = new Set<string>();
  const e = uninstallEstate({
    ...(hosting === "ecs" ? { ecs: {} } : {}),
    scannedEstate: { ...inv, rows: inv.rows.map((r) => ({ ...r, id: ids.get(r.name) ?? r.id })) },
    historicalTags: tags,
    historicalReads: {
      "s3:GetBucketTagging": ({ Bucket }) => {
        if (Bucket === artifacts || Bucket === journal || Bucket === "unknown-bucket") {
          denied.add(Bucket);
          throw answer();
        }
        return { TagSet: [{ Key: "wardensec:install", Value: install }] };
      },
    },
  });
  return { e, tags, denied, artifacts, journal };
}

it.each([
  ["a server error", "InternalError", 500],
  ["throttling", "SlowDown", 503],
])("does not take %s on a custodian's bucket for its policy's refusal", async (_name, code, status) => {
  // Every retry is still made, with no wait before it.
  const dice = vi.spyOn(Math, "random").mockReturnValue(0);
  onTestFinished(() => dice.mockRestore());
  let answer = new SdkError(code, status);
  const { e, journal, artifacts } = protectedApplier("ecs", () => answer);
  const files = new Map<string, { text: string; mode: number }>();
  const { r, printed, progress } = await run(e, files);
  const text = printed.join("\n");
  expect(r, text).toEqual({ exit: 1, code: "UNINSTALL_PROOF_NOT_READ" });
  expect(progress).toMatchObject({ state: "proof_not_read", proof: null });
  for (const bucket of [journal, artifacts]) expect(text).toMatch(new RegExp(`Could not be checked: .*${bucket}`));
  expect(text).not.toContain("custodian could not be verified");
  expect(text).not.toContain("Uninstall finished.");
  expect(e.progress.some((p) => /"state":\s*"done"/.test(p))).toBe(false);
  const checked = await footprint(e, files);
  expect(checked.code, checked.lines.join("\n")).toBe(1);
  expect(checked.lines.join(" ").replace(/\s+/g, " ")).toContain("2 could not be checked;");
  expect(checked.lines.join(" ")).not.toContain("custodian");

  // The same buckets, once AWS answers with the policy's own refusal.
  answer = new SdkError("AccessDenied", 403);
  const again = await run(e, files);
  expect(again.r, again.printed.join("\n")).toEqual({ exit: 0, code: null });
  expect(again.printed.join("\n")).toContain("2 kept for the deployment custodian could not be verified;");
});

it("records a kept bucket nobody could read as not read, never as one that should not be there", async () => {
  let refused = true;
  const e: ReturnType<typeof uninstallEstate> = uninstallEstate({
    historicalReads: {
      "s3:GetBucketTagging": ({ Bucket }) => {
        if (refused && Bucket === EDGE_LOG_BUCKET && !e.stacks.has("wardensec-hub"))
          throw new SdkError("AccessDenied", 403);
        return { TagSet: [{ Key: "wardensec:install", Value: e.inventory.install_id }] };
      },
    },
  });
  const files = new Map<string, { text: string; mode: number }>();
  const { r, printed, progress } = await run(e, files);
  const text = printed.join("\n");
  expect(r, text).toEqual({ exit: 1, code: "UNINSTALL_PROOF_NOT_READ" });
  expect(text).toMatch(/^Tag search: \d+ left; 0 of them should not be there; 1 could not be checked;/m);
  expect(progress).toMatchObject({ state: "proof_not_read", proof: null });
  expect(progress?.steps.at(-1)).toMatchObject({ action: "after_uninstall_proof", status: "pending" });
  // What the console draws from the same record.
  const rendered = progress === null ? "" : progressLines(progress).join("\n");
  expect(rendered).toContain("After uninstall: not read. The uninstall is not finished until it is.");
  expect(rendered).not.toContain("should not be there");

  refused = false;
  const again = await run(e, files);
  expect(again.r, again.printed.join("\n")).toEqual({ exit: 0, code: null });
  expect(again.progress).toMatchObject({ state: "done", proof: { stray: 0 } });
});

it("records only what was read as standing when a leftover and an unread resource are found together", async () => {
  const e = uninstallEstate({
    historicalTags: [NAT, PCX],
    historicalReads: {
      "ec2:DescribeNatGateways": () => ({ NatGateways: [{ NatGatewayId: NAT.split("/")[1], State: "available" }] }),
      "ec2:DescribeVpcPeeringConnections": () => {
        throw new SdkError("InternalError", 500);
      },
    },
  });
  const { r, printed, progress } = await run(e);
  expect(r).toEqual({ exit: 1, code: "UNINSTALL_PROOF_FAILED" });
  expect(count(printed)).toMatch(/; 1 of them should not be there; 1 could not be checked;/);
  expect(progress).toMatchObject({ state: "proof_failed", proof: { stray: 1 } });
});

it.each(["ecs", "eks"])(
  "proves signed %s removal with protected applier buckets and exact cluster keeps",
  async (hosting) => {
    const { e, tags, denied, artifacts, journal } = protectedApplier(hosting);
    const files = new Map<string, { text: string; mode: number }>();
    const result = await run(e, files);
    expect(result.r.exit, result.printed.slice(-14).join("\n")).toBe(0);
    const frozen = e.calls.filter((c) => c.action === "PutFunctionConcurrency").map((c) => c.input.FunctionName);
    const prefix = `arn:aws:lambda:${REGION}:${HUB_ACCOUNT}:function:`;
    expect(frozen).toContain(`${prefix}wardensec-applier`);
    expect(frozen).not.toContain(`${prefix}wardensec-applier-fuse`);
    expect(
      e.deletes.filter((d) => d.endsWith(" stack wardensec-gate") || d.endsWith(" stack wardensec-applier")),
    ).toEqual(["admin stack wardensec-gate", "admin stack wardensec-applier"]);
    expect(denied).toEqual(new Set([artifacts, journal]));
    const checked = await footprint(e, files);
    expect(checked.code, checked.lines.join("\n")).toBe(0);
    // The buckets' kept policies refuse this session, so they are said as the custodian's to verify, never as read.
    for (const arn of tags) {
      const row = unwrapped(checked.lines).find((l) => l.includes(`‹${arn}›`));
      expect(row, arn).toMatch(arn.includes(":s3:::") ? /^UNCHECKED .*deployment custodian's own policy/ : /^KEPT /);
    }
    expect(checked.lines.join(" ").replace(/\s+/g, " ")).toContain(
      "2 kept for the deployment custodian could not be verified;",
    );
    expect(
      checked.lines
        .join(" ")
        .replace(/\s+/g, " ")
        .includes(`aws eks delete-addon --cluster-name prod --addon-name eks-pod-identity-agent --region ${REGION}`),
    ).toBe(hosting === "eks");
    tags.push("arn:aws:s3:::unknown-bucket", addonArn("unrelated"));
    const stray = await footprint(e, files);
    expect(stray.code).toBe(1);
    expect(unwrapped(stray.lines).join("\n")).toMatch(/UNCHECKED .*unknown-bucket/);
    expect(unwrapped(stray.lines).join("\n")).toMatch(/SHOULD-NOT .*unrelated/);
    expect((await run(e, files)).r.code).toBe("UNINSTALL_PROOF_FAILED");
  },
);

describe("member stacks under the names AWS gives a StackSet's instances", () => {
  const estateWith = (part: "member" | "member-defend", answer?: string) => {
    const instances = asInstances(inventory({ chart: false })).rows.filter((r) => r.part === part);
    return uninstallEstate({
      written: (inv) => ({ ...inv, rows: [...inv.rows, ...instances] }),
      historicalReads: {
        "cloudformation:DescribeStackSet": (input) => {
          expect(input.StackSetName).toBe("wardensec-member-defend");
          if (answer !== undefined) throw new SdkError(answer, 404);
          return { StackSet: { StackSetName: "wardensec-member-defend", Status: "ACTIVE" } };
        },
      },
    });
  };

  it("leaves Watch's member stacks to their administrator, and still searches this account", async () => {
    const e = estateWith("member");
    const files = new Map<string, { text: string; mode: number }>();
    const result = await run(e, files);
    expect(result.r, result.printed.slice(-14).join("\n")).toEqual({ exit: 0, code: null });
    const checked = await footprint(e, files);
    expect(checked.code, checked.lines.join("\n")).toBe(0);
    const text = checked.lines.join(" ").replace(/\s+/g, " ");
    expect(text).not.toContain("AFTER_UNINSTALL_UNREAD");
    expect(text).toContain("Not searched: accounts where another administrator removes Warden's stacks.");
    for (const place of [MEMBER_A, MEMBER_B]) expect(text).toContain(`${place.account}: aws resourcegroupstaggingapi`);
  });

  it("reads the organization's policies before it finishes, though the hub names no organization", async () => {
    const e = estateWith("member");
    e.guard.unread = true;
    const files = new Map<string, { text: string; mode: number }>();
    const asked = () => e.calls.filter((c) => c.action === "ListPoliciesForTarget").length;
    // The first run and the retry from its journal ask the same thing, and stop on the same answer.
    for (const attempt of ["first", "retry"]) {
      const before = asked();
      const held = await run(e, files);
      const text = held.printed.join("\n");
      expect(held.r, `${attempt}: ${text}`).toEqual({ exit: 1, code: "UNINSTALL_PROOF_NOT_READ" });
      expect(asked(), attempt).toBeGreaterThan(before);
      expect(held.progress).toMatchObject({ state: "proof_not_read", proof: null });
      expect(text).not.toContain("Uninstall finished.");
      expect(e.progress.some((p) => /"state":\s*"done"/.test(p))).toBe(false);
    }
    Object.assign(e.guard, { attached: false, hub: false, noData: false, unread: false });
    const done = await run(e, files);
    expect(done.r, done.printed.join("\n")).toEqual({ exit: 0, code: null });
    expect(done.printed.join("\n")).toContain("No policy of wardensec-org is attached to this account any more.");
  });

  it.each([
    ["Watch", ["member"]],
    ["Watch and Defend", ["member", "member-defend"]],
  ] as const)(
    "never finishes %s unread once the file beside its approval is lost, before or after the approval ends",
    async (_name, parts) => {
      const rows = asInstances(inventory({ chart: false })).rows.filter((r) => parts.some((part) => part === r.part));
      const e = uninstallEstate({
        interruptReceiptDrain: { once: true },
        boundStorage: true,
        written: (inv) => ({ ...inv, rows: [...inv.rows, ...rows] }),
        historicalReads: {
          "cloudformation:DescribeStackSet": () => {
            throw new SdkError("StackSetNotFoundException", 404);
          },
        },
      });
      const files = new Map<string, { text: string; mode: number }>();
      const cut = await run(e, files);
      expect(cut.r.exit, cut.printed.join("\n")).toBe(1);
      expect(e.stacks.has("wardensec-hub")).toBe(true);
      const beside = [...files.keys()].filter((path) => path.endsWith("-organization"));
      expect(beside).toHaveLength(1);
      for (const path of beside) files.delete(path);

      e.guard.unread = true;
      const asked = () => e.calls.filter((c) => c.action === "ListPoliciesForTarget").length;
      for (const attempt of ["first", "second", "third", "ended", "ended again"]) {
        if (attempt === "ended") {
          const at = e.clock() + 3 * DAY;
          e.clock = () => at;
        }
        const before = asked();
        const held = await run(e, files);
        const text = held.printed.join("\n");
        expect(held.r, `${attempt}: ${text}`).toEqual({ exit: 1, code: "UNINSTALL_PROOF_NOT_READ" });
        expect(asked(), attempt).toBeGreaterThan(before);
        expect(text).toContain("could not read which organization policies are attached to this account");
        expect(text).not.toContain("Uninstall finished.");
        expect(e.progress.some((p) => /"state":\s*"done"/.test(p))).toBe(false);
      }
      expect(e.stacks.size).toBe(0);

      e.guard.unread = false;
      const done = await run(e, files);
      expect(done.r, done.printed.join("\n")).toEqual({ exit: 0, code: null });
      expect(done.printed.join("\n")).toContain("No policy of wardensec-org is attached to this account any more.");
    },
  );

  it.each([
    ["Watch", ["member"]],
    ["Watch and Defend", ["member", "member-defend"]],
  ] as const)(
    "keeps asking for the organization's policies when a removal of %s that ended is signed afresh with its member stacks gone",
    async (_name, parts) => {
      const absent = {
        "cloudformation:DescribeStackSet": () => {
          throw new SdkError("StackSetNotFoundException", 404);
        },
      };
      const rows = asInstances(inventory({ chart: false })).rows.filter((r) => parts.some((part) => part === r.part));
      const earlier = uninstallEstate({
        interruptReceiptDrain: { once: true },
        boundStorage: true,
        decommissionTiming: { nowMs: DAY / 4, expiresMs: DAY },
        written: (inv) => ({ ...inv, rows: [...inv.rows, ...rows] }),
        historicalReads: absent,
      });
      earlier.clock = () => Date.parse("2026-10-20T15:45:00Z");
      const files = new Map<string, { text: string; mode: number }>();
      const cut = await run(earlier, files);
      expect(cut.r.exit, cut.printed.join("\n")).toBe(1);
      expect(earlier.stacks.has("wardensec-hub")).toBe(true);
      const beside = () => [...files.keys()].filter((path) => path.endsWith("-organization"));
      const [lost] = beside();
      expect(beside()).toHaveLength(1);
      files.delete(lost ?? "");

      const e = uninstallEstate({ boundStorage: true, historicalReads: absent });
      expect(e.decommissionRef).not.toBe(earlier.decommissionRef);
      e.guard.unread = true;
      for (const attempt of ["first", "second"]) {
        const held = await run(e, files);
        const text = held.printed.join("\n");
        expect(held.r, `${attempt}: ${text.slice(-3000)}`).toEqual({ exit: 1, code: "UNINSTALL_PROOF_NOT_READ" });
        expect(text).not.toContain("Uninstall finished.");
      }
      expect(e.stacks.size).toBe(0);
      expect(beside()).toHaveLength(1);
      expect(beside()).not.toContain(lost);

      e.guard.unread = false;
      const done = await run(e, files);
      expect(done.r, done.printed.join("\n")).toEqual({ exit: 0, code: null });
    },
  );

  it.each([
    ["is gone", "StackSetNotFoundException"],
    ["still stands", undefined],
  ] as const)("asks for Defend's StackSet by its own name when it %s", async (_name, answer) => {
    const e = estateWith("member-defend", answer);
    const result = await run(e);
    const step = result.progress?.steps.find((s) => s.action === "delete_stackset_instances");
    expect(step?.target).toBe("wardensec-member-defend");
    const text = result.printed.join("\n");
    expect(text).not.toContain("ManagementAccountAct");
    if (answer === undefined) {
      expect(result.r.code, text).toBe("UNINSTALL_STEP_FAILED");
      expect(step).toMatchObject({ status: "failed", code: "MemberDefendStands" });
      expect(text).toContain("The administrator of wardensec-member-defend deletes its instances");
      expect(e.stacks.has("wardensec-hub")).toBe(true);
    } else expect(result.r, result.printed.slice(-14).join("\n")).toEqual({ exit: 0, code: null });
  });
});

it("keeps only the stopped journal's approved cluster add-on and gives optional removal", async () => {
  const install = "abcd2345";
  const scope = { install, account: HUB_ACCOUNT, region: REGION, partition: "aws", deployRoleSuffix: "V2" as const };
  const stack = `arn:aws:cloudformation:${REGION}:${HUB_ACCOUNT}:stack/wardensec-cluster/00000000-0000-0000-0000-000000000123`;
  const e = uninstallEstate();
  e.stacks.clear();
  const files = new Map<string, { text: string; mode: number }>();
  const io = memoryNamesIo(files);
  const journal = targetsJournal(io, "/journal", scope, "stopped");
  const targets = Object.fromEntries(UNINSTALL_STACKS.map((n) => [n, n === "wardensec-cluster" ? stack : null]));
  const row: NameRow = {
    verb: "keep",
    reason: "keeper_decides",
    kind: "AWS::EKS::Addon",
    name: "prod|eks-pod-identity-agent",
    source: { stackId: stack, logical: "PodIdentityAgent" },
  };
  journal.approve(targets);
  stoppedApproval(io, "/journal", scope, targets).save(new Map(), [], [], [nameProof(row)], {
    "wardensec-cluster": await stackEvidence(() => Promise.resolve({ items: [], next: null })),
  });
  journal.record("wardensec-cluster", stack);
  expect(writeNames(io, "/journal", { ...scope, read: "", rows: [row] }, e.clock(), { stopped: true })).toEqual({
    state: "written",
  });
  const check = (cluster: string) =>
    footprint(
      {
        ...e,
        transport: async () =>
          jsonAnswer({
            ResourceTagMappingList: [
              { ResourceARN: addonArn(cluster), Tags: [{ Key: "wardensec:install", Value: install }] },
            ],
          }),
      },
      files,
    );
  const result = await check("prod");
  expect(result.code, result.lines.join("\n")).toBe(0);
  expect(result.lines.join("\n")).toContain(
    `aws eks delete-addon --cluster-name prod --addon-name eks-pod-identity-agent --region ${REGION}`,
  );
  const other = await check("other");
  expect(other.code).toBe(1);
  expect(other.lines.join("\n")).not.toContain("delete-addon");
});
