import { globSync, readFileSync } from "node:fs";
import { expect, it, vi } from "vitest";
import { fakeAws } from "../launch/__fixtures__/aws.js";
import { parentDelegationTtl } from "../launch/delegation-ttl.js";
import { dnsChangeJournal } from "../setup/dns-change-journal.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { STACK_NAMES } from "./contract.js";
import { listDnsRecords } from "./dns-records.js";
import { removeValidationRecords } from "./retained.js";
import { readValidationRecords, removalDelegationNotice, validationSurvivors } from "./validation-records.js";

vi.mock("../launch/delegation-ttl.js", () => ({ parentDelegationTtl: vi.fn().mockResolvedValue(null) }));

const scope = { account: "111111111111", region: "us-east-1", partition: "aws", install: "q2r3s4t5" };
const arn = (name: string) =>
  `arn:aws:cloudformation:us-east-1:111111111111:stack/${name}/0a000000-0000-1000-8000-000000000000`;
const targets = { [STACK_NAMES.address]: arn(STACK_NAMES.address), [STACK_NAMES.edge]: arn(STACK_NAMES.edge) };
const zone = "Z0482068PK45Z8EAAGQ8";
const cert = "arn:aws:acm:us-east-1:111111111111:certificate/0a000000-0000-1000-8000-000000000000";
const records = ["console", "sign"].map((label) => ({
  Name: `_a1.${label}.wardensec.example.com.`,
  Type: "CNAME",
  Value:
    label === "console"
      ? "_1bdd1359e1feffdc0e9c7be77b058af3.wzccmgtwzk.acm-validations.aws."
      : `_${label}.acm-validations.aws.`,
}));
const sets = records.map(({ Name, Type, Value }) => ({ Name, Type, TTL: 300, ResourceRecords: [{ Value }] }));
const apex = (ttl: number) => [
  { Name: "wardensec.example.com.", Type: "NS", TTL: ttl },
  { Name: "wardensec.example.com.", Type: "SOA" },
];

function estate(edgeZone = zone, initial: object[] = [...apex(300), ...sets]) {
  let live = initial;
  return fakeAws({
    "cloudformation:DescribeStacks": ({ StackName }) => {
      const edge = StackName === targets[STACK_NAMES.edge];
      return {
        Stacks: [
          {
            StackId: StackName,
            StackName: edge ? STACK_NAMES.edge : STACK_NAMES.address,
            StackStatus: "CREATE_COMPLETE",
            Parameters: [
              { ParameterKey: "InstallId", ParameterValue: scope.install },
              edge
                ? { ParameterKey: "ZoneId", ParameterValue: edgeZone }
                : { ParameterKey: "WhereDnsLives", ParameterValue: "elsewhere" },
            ],
          },
        ],
      };
    },
    "cloudformation:ListStackResources": ({ StackName }) => ({
      StackResourceSummaries: [
        StackName === targets[STACK_NAMES.edge]
          ? {
              LogicalResourceId: "Certificate",
              ResourceType: "AWS::CertificateManager::Certificate",
              PhysicalResourceId: cert,
            }
          : { LogicalResourceId: "Zone", ResourceType: "AWS::Route53::HostedZone", PhysicalResourceId: zone },
      ],
    }),
    "acm:DescribeCertificate": () => ({
      Certificate: {
        CertificateArn: cert,
        DomainValidationOptions: records.map((ResourceRecord) => ({ ResourceRecord })),
      },
    }),
    "route53:ListResourceRecordSets": () => ({ IsTruncated: false, ResourceRecordSets: live }),
    "route53:GetChange": ({ Id }) => ({ ChangeInfo: { Id, Status: "INSYNC" } }),
    "route53:ChangeResourceRecordSets": () => {
      live = apex(300);
      return { ChangeInfo: { Id: "/change/C1", Status: "PENDING" } };
    },
  });
}

it.each([
  "_token.acm-validations.aws.example.com.",
  "_token.one.two.acm-validations.aws.",
  "_token.-invalid.acm-validations.aws.",
  "_token.invalid-.acm-validations.aws.",
  "_token..acm-validations.aws.",
  `_token.${"x".repeat(64)}.acm-validations.aws.`,
  "token.wzccmgtwzk.acm-validations.aws.",
])("refuses a certificate target outside the ACM validation format (%s)", async (value) => {
  const e = estate();
  e.set("acm:DescribeCertificate", () => ({
    Certificate: {
      CertificateArn: cert,
      DomainValidationOptions: records.map((r) => ({ ResourceRecord: { ...r, Value: value } })),
    },
  }));
  expect(await readValidationRecords(e.aws, scope, targets)).toBeNull();
  expect(e.calls.some((call) => call.action === "ChangeResourceRecordSets")).toBe(false);
});

it("deletes only exact certificate records from the install's zone", async () => {
  const { aws, calls } = estate();
  const snapshot = await readValidationRecords(aws, scope, targets);
  expect(snapshot?.owned).toBe(true);
  const journal = dnsChangeJournal(makeTempDir("validation-change-"));
  const remaining = await removeValidationRecords(
    aws,
    snapshot,
    zone,
    await listDnsRecords(aws, zone),
    undefined,
    journal,
  );
  expect(calls.filter((c) => c.action === "GetChange").map((c) => c.input)).toEqual([{ Id: "/change/C1" }]);
  expect(remaining).toEqual(apex(300));
  expect(calls.find((call) => call.action === "ChangeResourceRecordSets")?.input).toEqual({
    HostedZoneId: zone,
    ChangeBatch: { Changes: sets.map((ResourceRecordSet) => ({ Action: "DELETE", ResourceRecordSet })) },
  });
  await removeValidationRecords(aws, snapshot, zone, remaining, undefined, journal);
  expect(calls.filter((call) => call.action === "ChangeResourceRecordSets")).toHaveLength(1);
});

it.each([
  { Id: "/change/C2", Status: "INSYNC" },
  { Id: "/change/C1", Status: "PENDING" },
])("requires INSYNC for the exact record deletion before readback (%j)", async (info) => {
  const e = estate();
  const snapshot = await readValidationRecords(e.aws, scope, targets);
  const live = await listDnsRecords(e.aws, zone);
  e.set("route53:GetChange", () => ({ ChangeInfo: info }));
  await expect(
    removeValidationRecords(
      e.aws,
      snapshot,
      zone,
      live,
      () => Promise.resolve(),
      dnsChangeJournal(makeTempDir("validation-change-")),
    ),
  ).rejects.toThrow(/change ID|INSYNC/);
  expect(e.calls.at(-1)?.action).toBe("GetChange");
});
it.each([true, false])("resumes the CNAME deletion with records absent and a lost reply of %s", async (lost) => {
  const e = estate();
  const dir = makeTempDir("validation-resume-");
  const snapshot = await readValidationRecords(e.aws, scope, targets);
  const call = e.aws.call.bind(e.aws);
  let pending = true;
  e.aws.call = (async (service, action, params, schema, opts) => {
    const result = await call(service, action, params, schema, opts);
    if (action === "ChangeResourceRecordSets" && lost) throw new Error("Connection reset");
    if (action === "GetChange" && pending) return schema.parse({ ChangeInfo: { Id: params.Id, Status: "PENDING" } });
    return result;
  }) as typeof e.aws.call;
  const delays: number[] = [];
  const notice = vi.fn();
  const run = async () =>
    removeValidationRecords(
      e.aws,
      snapshot,
      zone,
      await listDnsRecords(e.aws, zone),
      (ms) => {
        delays.push(ms);
        return Promise.resolve();
      },
      dnsChangeJournal(dir),
      undefined,
      notice,
    );
  await expect(run()).rejects.toThrow();
  expect(await listDnsRecords(e.aws, zone)).toEqual(apex(300));
  if (lost) {
    for (let retry = 0; retry < 3; retry++) expect(await run()).toEqual(apex(300));
    expect(delays).toEqual([20 * 60_000]);
    expect(notice).toHaveBeenCalledExactlyOnceWith(expect.stringContaining("status could not be read"));
  } else {
    await expect(run()).rejects.toThrow(/INSYNC/);
    pending = false;
    expect(await run()).toEqual(apex(300));
  }
  expect(e.calls.filter((c) => c.action === "ChangeResourceRecordSets")).toHaveLength(1);
});

it("rereads the zone after the lost-reply wait and keeps a record added during it", async () => {
  const e = estate(zone, apex(300));
  const journal = dnsChangeJournal(makeTempDir("validation-readback-"));
  const receipt = journal("delete-validation", zone);
  receipt.request(sets.map((ResourceRecordSet) => ({ Action: "DELETE", ResourceRecordSet })));
  const changed = [...apex(300), { ...sets[0], ResourceRecords: [{ Value: "new.example.com." }] }];
  const sleep = () => {
    e.set("route53:ListResourceRecordSets", () => ({ IsTruncated: false, ResourceRecordSets: changed }));
    return Promise.resolve();
  };
  const after = await removeValidationRecords(e.aws, null, zone, apex(300), sleep, journal);
  expect(after).toEqual(changed);
  expect(receipt.absentAfterWait()).toBe(false);
  expect(e.calls.some((call) => call.action === "ChangeResourceRecordSets")).toBe(false);
});

it("saves the complete approved deletion and refuses a changed batch on retry", async () => {
  const e = estate();
  const snapshot = await readValidationRecords(e.aws, scope, targets);
  const dir = makeTempDir("validation-intent-");
  const journal = dnsChangeJournal(dir);
  e.set("route53:ChangeResourceRecordSets", () => {
    throw new Error("reply lost");
  });
  const live = await listDnsRecords(e.aws, zone);
  await expect(removeValidationRecords(e.aws, snapshot, zone, live, undefined, journal)).rejects.toThrow("reply lost");
  const [path] = globSync("dns-changes/*", { cwd: dir });
  expect(JSON.parse(readFileSync(`${dir}/${path}`, "utf8"))).toEqual(
    sets.map((ResourceRecordSet) => ({ Action: "DELETE", ResourceRecordSet })),
  );
  const edited = live.map((r) => (r.Name === sets[0]?.Name ? { ...r, TTL: 60 } : r));
  await expect(removeValidationRecords(e.aws, snapshot, zone, edited, undefined, journal)).rejects.toThrow(
    /approved change/,
  );
  expect(e.calls.filter((c) => c.action === "ChangeResourceRecordSets")).toHaveLength(1);
});

it("polls the saved deletion before accepting any evidence when the edge read fails", async () => {
  const e = estate();
  const snapshot = await readValidationRecords(e.aws, scope, targets);
  const journal = dnsChangeJournal(makeTempDir("validation-unknown-"));
  await removeValidationRecords(e.aws, snapshot, zone, await listDnsRecords(e.aws, zone), undefined, journal);
  e.set("route53:GetChange", ({ Id }) => ({ ChangeInfo: { Id, Status: "PENDING" } }));
  const sleep = () => Promise.resolve();
  const listing = vi.fn(() => listDnsRecords(e.aws, zone));
  const edgeGone = vi.fn(async () => false);
  for (const unknown of [snapshot, null]) {
    const count = e.calls.length;
    await expect(removeValidationRecords(e.aws, unknown, zone, listing, sleep, journal, edgeGone)).rejects.toThrow(
      /INSYNC/,
    );
    expect(e.calls.slice(count).map((c) => c.action)).toEqual(Array(60).fill("GetChange"));
  }
  expect(edgeGone).not.toHaveBeenCalled();
  e.set("route53:GetChange", ({ Id }) => ({ ChangeInfo: { Id, Status: "INSYNC" } }));
  await expect(removeValidationRecords(e.aws, snapshot, zone, listing, sleep, journal, edgeGone)).rejects.toThrow(
    /zone was kept/,
  );
  expect(await removeValidationRecords(e.aws, null, zone, listing, sleep, journal, edgeGone)).toEqual(apex(300));
  expect(listing).toHaveBeenCalledTimes(2);
});

it("defers a pending validation deletion, then resumes the exact saved Route 53 change", async () => {
  const e = estate();
  const snapshot = await readValidationRecords(e.aws, scope, targets);
  const journal = dnsChangeJournal(makeTempDir("validation-pending-"));
  const listing = () => listDnsRecords(e.aws, zone);
  const sleep = vi.fn(() => Promise.resolve());
  e.set("route53:GetChange", ({ Id }) => ({ ChangeInfo: { Id, Status: "PENDING" } }));
  await expect(
    removeValidationRecords(e.aws, snapshot, zone, listing, sleep, journal, undefined, undefined, true),
  ).rejects.toThrow(/still pending/);
  expect(sleep).not.toHaveBeenCalled();
  expect(journal("delete-validation", zone).id()).toBe("/change/C1");

  const before = e.calls.length;
  await expect(
    removeValidationRecords(e.aws, snapshot, zone, listing, sleep, journal, undefined, undefined, true),
  ).rejects.toThrow(/still pending/);
  expect(e.calls.slice(before).map(({ action, input }) => [action, input])).toEqual([
    ["GetChange", { Id: "/change/C1" }],
  ]);
  expect(sleep).not.toHaveBeenCalled();

  e.set("route53:GetChange", ({ Id }) => ({ ChangeInfo: { Id, Status: "INSYNC" } }));
  expect(await removeValidationRecords(e.aws, snapshot, zone, listing, sleep, journal)).toEqual(apex(300));
  expect(e.calls.filter((c) => c.action === "ChangeResourceRecordSets")).toHaveLength(1);
  expect(e.calls.filter((c) => c.action === "GetChange").map((c) => c.input)).toEqual(
    Array(3).fill({ Id: "/change/C1" }),
  );
});

it("finishes repeated checks of absent certificate records without a submission or a wait", async () => {
  const e = estate(zone, apex(300));
  const snapshot = await readValidationRecords(e.aws, scope, targets);
  const sleep = vi.fn(() => Promise.resolve());
  const journal = dnsChangeJournal(makeTempDir("validation-absent-"));
  for (let i = 0; i < 2; i++)
    expect(await removeValidationRecords(e.aws, snapshot, zone, apex(300), sleep, journal)).toEqual(apex(300));
  expect(sleep).not.toHaveBeenCalled();
  expect(e.calls.some((c) => c.action === "ChangeResourceRecordSets")).toBe(false);
});

it.each([
  { ...sets[0], TTL: 600 },
  { ...sets[0], ResourceRecords: [{ Value: records[0]?.Value, extra: true }] },
  { ...sets[0], ResourceRecords: [{ Value: "_different.acm-validations.aws." }] },
  { ...sets[0], SetIdentifier: "customer", Weight: 10 },
  { ...sets[0], Name: "_another.console.wardensec.example.com." },
])("keeps a different record set despite a similar name ($Name)", async (changed) => {
  const { aws, calls } = estate(zone, [...apex(300), changed]);
  const snapshot = await readValidationRecords(aws, scope, targets);
  const live = await listDnsRecords(aws, zone);
  expect(await removeValidationRecords(aws, snapshot, zone, live)).toEqual(live);
  expect(calls.some((call) => call.action === "ChangeResourceRecordSets")).toBe(false);
});

it("recognizes the approved certificate records across DNS name presentation changes", async () => {
  const normalized = sets.map((r) => ({
    ...r,
    Name: r.Name.toUpperCase().slice(0, -1),
    ResourceRecords: r.ResourceRecords.map(({ Value }) => ({ Value: Value.toUpperCase().slice(0, -1) })),
  }));
  const { aws, calls } = estate(zone, [...apex(300), ...normalized]);
  const snapshot = await readValidationRecords(aws, scope, targets);
  if (!snapshot) throw new Error("missing certificate records");
  expect(await validationSurvivors(aws, snapshot)).toEqual(snapshot.records);
  const journal = dnsChangeJournal(makeTempDir("validation-name-retry-"));
  journal("delete-validation", zone).request(
    sets.map((ResourceRecordSet) => ({ Action: "DELETE", ResourceRecordSet })),
  );
  expect(
    await removeValidationRecords(
      aws,
      snapshot,
      zone,
      await listDnsRecords(aws, zone),
      () => Promise.resolve(),
      journal,
    ),
  ).toEqual(apex(300));
  expect(calls.find((c) => c.action === "ChangeResourceRecordSets")?.input.ChangeBatch).toEqual({
    Changes: sets.map((ResourceRecordSet) => ({ Action: "DELETE", ResourceRecordSet })),
  });
});

it("names the exact records and values in the customer's zone without writing it", async () => {
  const customer = "ZCUSTOMERZONE";
  const { aws, calls } = estate(customer);
  const snapshot = await readValidationRecords(aws, scope, targets);
  expect(snapshot?.owned).toBe(false);
  if (!snapshot) throw new Error("missing validation snapshot");
  const live = await listDnsRecords(aws, customer);
  expect(await removeValidationRecords(aws, snapshot, customer, live)).toEqual(live);
  expect(await validationSurvivors(aws, snapshot)).toEqual(
    records.map(({ Name, Type, Value }) => ({ name: Name, type: Type, zone: customer, value: Value })),
  );
  expect(calls.some((call) => call.action === "ChangeResourceRecordSets")).toBe(false);
});

it.each([
  [172800, null, 172800],
  [300, 3600, 3600],
])("reports the older TTL at removal start (%s child, %s parent)", async (child, parent, wait) => {
  vi.mocked(parentDelegationTtl).mockResolvedValueOnce(parent);
  const { aws } = estate(zone, apex(child));
  const now = Date.parse("2026-11-27T10:00:00Z");
  expect(await removalDelegationNotice(aws, scope, targets, now)).toEqual([
    expect.stringContaining(
      `2026-11-27T10:00:00.000Z, the longest observed NS TTL for wardensec.example.com. was ${wait} seconds`,
    ),
  ]);
});

it("leaves a customer's lookalike CNAME beside the install's exact records", async () => {
  const lookalike = {
    Name: "_a1.console.wardensec.example.com.",
    Type: "CNAME",
    TTL: 300,
    ResourceRecords: [{ Value: "_customer.acm-validations.aws." }],
  };
  const other = { ...lookalike, Name: "_a2.console.wardensec.example.com.", ResourceRecords: sets[0]?.ResourceRecords };
  let live: object[] = [...apex(300), ...sets.slice(1), lookalike, other];
  const base = estate(zone, live);
  const changes: unknown[] = [];
  base.set("route53:ListResourceRecordSets", () => ({ IsTruncated: false, ResourceRecordSets: live }));
  base.set("route53:ChangeResourceRecordSets", (input) => {
    const deleted = (input as { ChangeBatch: { Changes: { ResourceRecordSet: object }[] } }).ChangeBatch.Changes;
    changes.push(...deleted);
    live = live.filter((r) => !deleted.some((c) => JSON.stringify(c.ResourceRecordSet) === JSON.stringify(r)));
    return { ChangeInfo: { Id: "/change/C1", Status: "PENDING" } };
  });
  const snapshot = await readValidationRecords(base.aws, scope, targets);
  const remaining = await removeValidationRecords(
    base.aws,
    snapshot,
    zone,
    await listDnsRecords(base.aws, zone),
    undefined,
    dnsChangeJournal(makeTempDir("validation-change-")),
  );
  expect(changes).toEqual([{ Action: "DELETE", ResourceRecordSet: sets[1] }]);
  expect(remaining).toEqual([...apex(300), lookalike, other]);
});

it("covers each production Route 53 record writer with a resume scenario", () => {
  const writers = globSync("src/**/*.ts").filter(
    (file) =>
      !file.endsWith(".test.ts") &&
      !file.includes("/__fixtures__/") &&
      /\.call\(\s*"route53",\s*"ChangeResourceRecordSets"/.test(readFileSync(file, "utf8")),
  );
  expect(writers.sort()).toEqual(["src/install/retained.ts", "src/setup/bootstrap/zone-ttl.ts"]);
});

it("covers the entry points that construct zone removal operations", () => {
  const callers = globSync("src/**/*.ts")
    .filter((file) => !file.endsWith(".test.ts") && !file.includes("/__fixtures__/"))
    .flatMap((file) => {
      const source = readFileSync(file, "utf8");
      return [...source.matchAll(/= (?:uninstallPortsOf|retainedOps)\(/g)].map(({ index }) => {
        const owner = [...source.slice(0, index).matchAll(/^(?:export )?(?:async )?function (\w+)\(/gm)].at(-1)?.[1];
        return `${file}#${owner}`;
      });
    });
  expect(callers.sort()).toEqual([
    "src/install/uninstall-ports.ts#uninstallPortsOf",
    "src/setup/uninstall-entry.ts#resumeAfterHub",
    "src/setup/uninstall-entry.ts#signedEntry",
    "src/setup/uninstall/front-door.ts#frontDoorRemovalOf",
    "src/setup/uninstall/stopped.ts#stoppedUninstall",
  ]);
});
