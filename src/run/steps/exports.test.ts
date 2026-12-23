import type { PutObjectCommand } from "@aws-sdk/client-s3";
import { describe, expect, it, vi } from "vitest";
import { securityHubClient } from "../../awslite/svc/securityhub.js";
import { deliveryReceiptWords } from "../../console/words/run-delivery.js";
import { ACCOUNT, finding, H32, OTHER_ACCOUNT, REGION, RUN_ID, T1 } from "../../model/__fixtures__/samples.js";
import type { ExportTarget } from "../../model/config.js";
import { findingIdFor } from "../../model/finding.js";
import { sha256Hex } from "../../model/primitives.js";
import { RunDeliveryRecord } from "../../model/run-delivery.js";
import { Fake, jsonAnswer, serviceOptions } from "../../testing/__fixtures__/awslite-fake.js";
import type { AuthorityRun } from "../authority.js";
import type { StepContext } from "../lifecycle.js";
import {
  deliverFindingExports,
  exportCommittedFindings,
  type FindingExportInput,
  liveExportPorts,
  signedExportTargets,
} from "./exports/index.js";

const scope = {
  hub: OTHER_ACCOUNT,
  region: REGION,
  instance: "prod",
  partition: "aws",
  run: RUN_ID,
  at: T1,
  keyed: () => H32,
};
const files: ExportTarget = {
  id: "x-01",
  sink: "files",
  formats: ["csv", "jsonl", "ocsf", "asff"],
  content: ["findings"],
  min_severity: "high",
  text_mode: "ids_only",
};
const security: ExportTarget = { ...files, id: "x-02", sink: "securityhub", formats: ["asff"] };
const events: ExportTarget = { ...files, id: "x-03", sink: "eventbridge", formats: ["ocsf"] };
function signed(targets: unknown) {
  return {
    state: { status: "folded", degraded: null, install: {}, head: {}, tampered: [], strays: [], policy_changes: {} },
    policy: { source: "ledger", values: { "export.targets": targets } },
    now: { late: Date.parse(T1) },
  } as unknown as AuthorityRun;
}

function sample(n: number) {
  const fingerprint = sha256Hex(String(n));
  return {
    ...finding(),
    fingerprint,
    finding_id: findingIdFor(fingerprint),
    title: "=hidden-title",
    cluster: "hidden-cluster",
  };
}

const findings = Array.from({ length: 101 }, (_, i) => sample(i));

function world(
  targets: ExportTarget[],
  fake = new Fake(() => {
    throw new Error("unexpected request");
  }),
) {
  const send = vi.fn(async (_command: PutObjectCommand) => ({}));
  const ready = vi.fn(() => Promise.resolve());
  const ctx = {
    clients: {
      client: () => ({ send }),
      lite: () => ({ ready, options: () => serviceOptions(fake.transport, { region: REGION }) }),
    },
    signal: new AbortController().signal,
    deadline: { remaining: () => 60000 },
    run: { time: { trusted: { reading: () => ({ aws_ms: Date.parse(T1), now: { late: Date.parse(T1) } }) } } },
  } as unknown as StepContext;
  const input: FindingExportInput = {
    scope,
    committed: true,
    targets,
    findings,
    stop: () => null,
    ports: vi.fn(() => liveExportPorts(ctx, scope)),
  };
  return { input, send, ctx, ready };
}

describe("finding exports", () => {
  it("requires a clean signed list, never a stale, duplicate or malformed target", () => {
    const run = signed([files]);
    expect(signedExportTargets(run)).toEqual([files]);
    for (const source of [
      null,
      signed([files, files]),
      signed([files, { ...files, id: "../bad" }]),
      signed([{ ...files, min_severity: "any" }]),
      { ...run, skewed: true },
      { ...run, policy: { ...run.policy, source: "defaults" as const } },
      { ...run, state: { ...run.state, tampered: ["bad"] } } as unknown as AuthorityRun,
    ]) {
      expect(signedExportTargets(source)).toEqual([]);
    }
  });

  it("never opens a destination for an unconfirmed commit, a mismatched format, or a different content selection", async () => {
    const { input } = world([security, events]);
    expect((await deliverFindingExports({ ...input, committed: false })).map((r) => r.reason)).toEqual([
      "commit",
      "commit",
    ]);
    const receipts = await deliverFindingExports({
      ...input,
      targets: [
        { ...security, formats: ["csv"] },
        { ...events, content: ["health"] },
      ],
    });
    expect(receipts.map((r) => r.reason)).toEqual(["format", "content"]);
    expect(input.ports).not.toHaveBeenCalled();
  });

  it("stores write-once, deterministic, filtered files with no raw estate data and records each format", async () => {
    const { input, send } = world([files]);
    const f = sample(1);
    const low = { ...sample(3), severity: { ...f.severity, assigned: "low" as const } };
    const rows = [sample(2), low, f];
    const result = await deliverFindingExports({ ...input, findings: rows });
    expect(result.map((r) => [r.outcome, r.sent])).toEqual(files.formats.map(() => ["sent", 2]));
    const objects = send.mock.calls.map(([command]) => command.input);
    expect(objects.map((o) => o.Key)).toEqual(files.formats.map((f) => `exports/prod/${RUN_ID}/x-01/000001.${f}`));
    for (const o of objects) {
      expect(o).toMatchObject({
        Bucket: `wardensec-spool-${OTHER_ACCOUNT}-prod`,
        ExpectedBucketOwner: OTHER_ACCOUNT,
        IfNoneMatch: "*",
      });
      expect(String(o.Body)).toContain(f.finding_id);
      expect(String(o.Body)).not.toContain(low.finding_id);
      expect(String(o.Body)).not.toMatch(/hidden|keys_created|user-7|evidence/);
      expect(String(o.Body)).not.toContain(ACCOUNT);
    }
    expect(String(objects[0]?.Body).split("\r\n")).toHaveLength(4);
    expect(
      String(objects[1]?.Body)
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line).finding_id),
    ).toEqual([f.finding_id, rows[0]?.finding_id].sort());
    expect(JSON.parse(String(objects[2]?.Body))[0]).toMatchObject({
      class_uid: 2004,
      severity_id: 5,
      type_uid: 200401,
    });
    expect(JSON.parse(String(objects[3]?.Body))[0]).toMatchObject({
      AwsAccountId: OTHER_ACCOUNT,
      SchemaVersion: "2018-10-08",
    });
    await deliverFindingExports({ ...input, findings: rows.reverse() });
    expect(send.mock.calls.slice(4).map(([cmd]) => cmd.input)).toEqual(objects);
  });

  it("uses standard detection finding activity IDs in files and events", async () => {
    const fake = new Fake(() =>
      jsonAnswer({
        FailedEntryCount: 0,
        Entries: [{ EventId: "created" }, { EventId: "updated" }, { EventId: "closed" }],
      }),
    );
    const { input, send } = world([{ ...files, formats: ["ocsf"] }, events], fake);
    await deliverFindingExports({
      ...input,
      findings: [
        sample(1),
        { ...sample(2), state: "PERSISTING" },
        { ...sample(3), state: "RESOLVED", resolved_at: T1 },
      ],
    });
    const records = JSON.parse(String(send.mock.calls[0]?.[0].input.Body));
    const entries = JSON.parse(String(fake.requests[0]?.body)).Entries;
    expect(entries.map(({ Detail }: { Detail: string }) => JSON.parse(Detail))).toEqual(records);
    expect(records).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          class_uid: 2004,
          activity_id: 1,
          type_uid: 200401,
          finding_info: expect.objectContaining({ uid: sample(1).finding_id }),
        }),
        expect.objectContaining({
          class_uid: 2004,
          activity_id: 2,
          type_uid: 200402,
          finding_info: expect.objectContaining({ uid: sample(2).finding_id }),
        }),
        expect.objectContaining({
          class_uid: 2004,
          activity_id: 3,
          type_uid: 200403,
          finding_info: expect.objectContaining({ uid: sample(3).finding_id }),
        }),
      ]),
    );
  });

  it("excludes shadow and suppressed rows before counting or sending to any destination", async () => {
    const hidden = [
      { ...sample(1), state: "SHADOW" as const, rule_id: "CR-001" },
      { ...sample(2), state: "SUPPRESSED" as const, suppression: { id: "S-0012", expires: T1 } },
    ];
    const visible = sample(3);
    const fake = new Fake((request) =>
      jsonAnswer(
        request.path === "/findings/import"
          ? { SuccessCount: 1, FailedCount: 0 }
          : { FailedEntryCount: 0, Entries: [{ EventId: "one" }] },
      ),
    );
    const { input, send } = world([files, security, events], fake);
    const empty = await deliverFindingExports({ ...input, findings: hidden });
    expect(empty).toHaveLength(6);
    for (const r of empty) expect(r).toMatchObject({ outcome: "skipped", reason: "empty", sent: 0, skipped: 0 });
    expect(input.ports).not.toHaveBeenCalled();

    const receipts = await deliverFindingExports({ ...input, findings: [...hidden, visible] });
    for (const r of receipts) expect(r).toMatchObject({ outcome: "sent", sent: 1, skipped: 0 });
    expect(send).toHaveBeenCalledTimes(4);
    expect(fake.requests).toHaveLength(2);
    const payloads = [
      ...send.mock.calls.map(([cmd]) => String(cmd.input.Body)),
      ...fake.requests.map((r) => r.body.toString()),
    ];
    for (const body of payloads) {
      expect(body).toContain(visible.finding_id);
      for (const row of hidden) expect(body).not.toContain(row.finding_id);
      expect(body).not.toMatch(/SHADOW|SUPPRESSED|CR-001/);
    }
  });

  it("allows only escaped titles and stops when the signed policy expires", async () => {
    const target: ExportTarget = { ...files, text_mode: "escaped", formats: ["csv"] };
    const { input, send, ctx } = world([target]);
    await deliverFindingExports({ ...input, findings: [sample(1)] });
    const csv = String(send.mock.calls[0]?.[0].input.Body);
    expect(csv).toContain("hidden-title");
    expect(csv).not.toMatch(/,=|hidden-cluster/);
    const run = signed([target]);
    const expired = {
      ...run,
      now: { ...run.now, late: run.now.late - 1 },
      state: { ...run.state, policy_changes: { "export.targets": [{ expires_ms: run.now.late }] } },
    } as unknown as AuthorityRun;
    expect(await exportCommittedFindings(ctx, expired, input)).toMatchObject([{ sent: 0, reason: "policy" }]);
    expect(send).toHaveBeenCalledTimes(1);
  });

  it("splits both services at their request limits and preserves partial acknowledgements", async () => {
    const sizes: Record<string, number[]> = { hub: [], bus: [] };
    const fake = new Fake((request) => {
      const body = JSON.parse(request.body.toString());
      if (request.path === "/findings/import") {
        const batch = body.Findings;
        sizes.hub?.push(batch.length);
        return jsonAnswer({
          SuccessCount: batch.length - 1,
          FailedCount: 1,
          FailedFindings: [{ Id: batch[0].Id, ErrorCode: "InvalidInput" }],
        });
      }
      sizes.bus?.push(body.Entries.length);
      return jsonAnswer({
        FailedEntryCount: 1,
        Entries: body.Entries.map((_: unknown, i: number) =>
          i === 0 ? { ErrorCode: "Denied" } : { EventId: `id-${i}` },
        ),
      });
    });
    const { input, ready } = world([security, events], fake);
    const receipts = await deliverFindingExports(input);
    expect(sizes).toEqual({ hub: [100, 1], bus: [...Array(10).fill(10), 1] });
    expect(ready).toHaveBeenCalledTimes(13);
    expect(receipts).toMatchObject([
      { outcome: "partial", sent: 99, refused: 2, unconfirmed: 0 },
      { outcome: "partial", sent: 90, refused: 11, unconfirmed: 0 },
    ]);
    const book = RunDeliveryRecord.parse({
      v: 1,
      instance_id: scope.instance,
      run_id: RUN_ID,
      channels: [],
      at: T1,
      exports: receipts,
    });
    expect(deliveryReceiptWords(book).join(" ")).toContain("delivered 99, refused 2");
    expect(fake.requests[0]).toMatchObject({ method: "POST", host: `securityhub.${REGION}.amazonaws.com` });
    const event = JSON.parse(String(fake.requests[2]?.body)).Entries[0];
    expect(event).toMatchObject({ Source: "wardensec.watch", DetailType: "Warden Finding", EventBusName: "default" });
    expect(JSON.parse(event.Detail).class_uid).toBe(2004);
  });

  it("does not count an ambiguous batch, leak error text, retry it or starve independent sinks", async () => {
    const fake = new Fake(() => {
      throw new Error("hidden failure");
    });
    const { input, send } = world([security, events, files], fake);
    send.mockRejectedValueOnce(new Error("hidden bucket"));
    const receipts = await deliverFindingExports(input);
    expect(receipts.slice(0, 3)).toMatchObject([
      { outcome: "failed", unconfirmed: 100, skipped: 1 },
      { outcome: "failed", unconfirmed: 10, skipped: 91 },
      { outcome: "failed", unconfirmed: 101 },
    ]);
    expect(receipts.at(-1)?.sent).toBe(101);
    expect(JSON.stringify(receipts)).not.toContain("hidden");
    expect(fake.requests).toHaveLength(2);
  });

  it("rejects inconsistent or unrelated Security Hub acknowledgements", async () => {
    for (const reply of [
      { SuccessCount: 2, FailedCount: 0 },
      { SuccessCount: 0, FailedCount: 1, FailedFindings: [{ Id: "other", ErrorCode: "invalid" }] },
      { SuccessCount: 0, FailedCount: 1 },
    ]) {
      const fake = new Fake(() => jsonAnswer(reply));
      await expect(
        securityHubClient(serviceOptions(fake.transport)).batchImportFindings([{ Id: "match" }]),
      ).rejects.toMatchObject({ kind: "malformed" });
    }
  });
});
