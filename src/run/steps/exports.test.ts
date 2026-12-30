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
  const warn = vi.fn();
  const ctx = {
    clients: {
      client: () => ({ send }),
      lite: () => ({ ready, options: () => serviceOptions(fake.transport, { region: REGION }) }),
    },
    signal: new AbortController().signal,
    deadline: { remaining: () => 60000 },
    log: { warn },
    run: { time: { trusted: { reading: () => ({ aws_ms: Date.parse(T1), now: { late: Date.parse(T1) } }) } } },
  } as unknown as StepContext;
  const input: FindingExportInput = {
    scope,
    committed: true,
    targets,
    findings,
    stop: () => null,
    wait: () => Promise.resolve(),
    ports: vi.fn(() => liveExportPorts(ctx, scope)),
  };
  return { input, send, ctx, ready, warn };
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

  it("tries every batch of a sink that never answers, never repeats an event, and starves no other sink", async () => {
    const order: string[] = [];
    const fake = new Fake((request) => {
      order.push(request.path === "/findings/import" ? "hub" : "bus");
      throw new Error("hidden failure");
    });
    const { input, send } = world([security, events, files], fake);
    send.mockImplementation(() => {
      order.push("file");
      return Promise.resolve({});
    });
    send.mockRejectedValueOnce(new Error("hidden bucket")).mockRejectedValueOnce(new Error("hidden bucket"));
    const receipts = await deliverFindingExports(input);
    expect(receipts.slice(0, 3)).toMatchObject([
      { outcome: "failed", sent: 0, unconfirmed: 101, skipped: 0 },
      { outcome: "failed", sent: 0, unconfirmed: 101, skipped: 0 },
      { outcome: "failed", sent: 0, unconfirmed: 101, skipped: 0 },
    ]);
    expect(receipts.slice(3).map((r) => r.sent)).toEqual([101, 101, 101]);
    expect(JSON.stringify(receipts)).not.toContain("hidden");
    // Security Hub drops a repeat, so each of its 2 batches is tried twice. Each of the 11 event batches goes out once.
    expect(order.filter((o) => o === "hub")).toHaveLength(4);
    const bus = fake.requests.filter((r) => r.path !== "/findings/import");
    expect(bus).toHaveLength(11);
    expect(new Set(bus.map((r) => r.body.toString())).size).toBe(11);
    // After three unanswered event batches the files go first.
    expect(order.lastIndexOf("file")).toBeLessThan(order.lastIndexOf("bus"));
  });

  it("sends batch 3 when batch 2 of 3 fails, and counts only batch 2 as not confirmed", async () => {
    const rows = findings.slice(0, 30);
    const fake = new Fake((request, n) => {
      if (n === 1) return jsonAnswer({ __type: "InternalFailure" }, 500);
      const { Entries } = JSON.parse(request.body.toString());
      return jsonAnswer({ FailedEntryCount: 0, Entries: Entries.map(() => ({ EventId: "id" })) });
    });
    const { input } = world([events], fake);
    expect(await deliverFindingExports({ ...input, findings: rows })).toMatchObject([
      { outcome: "partial", sent: 20, refused: 0, unconfirmed: 10, skipped: 0, reason: "delivery" },
    ]);
    expect(fake.requests).toHaveLength(3);
  });

  it("sends a throttled batch again once, for both services", async () => {
    let calls = 0;
    const wait = vi.fn(() => Promise.resolve());
    const fake = new Fake((request) => {
      calls += 1;
      if (calls % 2 === 1) return jsonAnswer({ __type: "ThrottlingException" }, 429);
      const body = JSON.parse(request.body.toString());
      return jsonAnswer(
        body.Findings !== undefined
          ? { SuccessCount: body.Findings.length, FailedCount: 0 }
          : { FailedEntryCount: 0, Entries: body.Entries.map(() => ({ EventId: "id" })) },
      );
    });
    const { input } = world([security, events], fake);
    const receipts = await deliverFindingExports({ ...input, findings: findings.slice(0, 10), wait });
    expect(receipts).toMatchObject([
      { outcome: "sent", sent: 10, refused: 0, unconfirmed: 0 },
      { outcome: "sent", sent: 10, refused: 0, unconfirmed: 0 },
    ]);
    expect(wait).toHaveBeenCalledTimes(2);
  });

  it("splits a rejected batch to the one bad record, sends every other one, and names it", async () => {
    const bad = [...findings].sort((a, b) => (a.finding_id < b.finding_id ? -1 : 1))[37]?.finding_id ?? "";
    const fake = new Fake((request) => {
      const text = request.body.toString();
      if (text.includes(bad)) return jsonAnswer({ __type: "InvalidInputException" }, 400);
      const body = JSON.parse(text);
      return jsonAnswer(
        body.Findings !== undefined
          ? { SuccessCount: body.Findings.length, FailedCount: 0 }
          : { FailedEntryCount: 0, Entries: body.Entries.map(() => ({ EventId: "id" })) },
      );
    });
    const { input, ctx, warn } = world([security, events], fake);
    expect(await exportCommittedFindings(ctx, signed([security, events]), input)).toMatchObject([
      { outcome: "partial", sent: 100, refused: 1, unconfirmed: 0, skipped: 0 },
      { outcome: "partial", sent: 100, refused: 1, unconfirmed: 0, skipped: 0 },
    ]);
    expect(warn.mock.calls).toEqual([
      ["export.refused", { slot: 2, sink: "securityhub", format: "asff", finding_id: bad }],
      ["export.refused", { slot: 3, sink: "eventbridge", format: "ocsf", finding_id: bad }],
    ]);
    // Finding one record in 100 takes about two requests a halving, never one per record.
    expect(fake.requests.filter((r) => r.path === "/findings/import").length).toBeLessThan(20);
  });

  it("names the records a partial answer refused for their content, and not those a service fault refused", async () => {
    const rows = findings.slice(0, 5);
    const fake = new Fake((request) => {
      const { Findings, Entries } = JSON.parse(request.body.toString());
      if (Findings !== undefined)
        return jsonAnswer({
          SuccessCount: 3,
          FailedCount: 2,
          FailedFindings: [
            { Id: Findings[1].Id, ErrorCode: "InvalidInput" },
            { Id: Findings[2].Id, ErrorCode: "InternalError" },
          ],
        });
      return jsonAnswer({
        FailedEntryCount: 2,
        Entries: Entries.map((_: unknown, i: number) =>
          i === 0
            ? { ErrorCode: "MalformedDetail" }
            : i === 1
              ? { ErrorCode: "ThrottlingException" }
              : { EventId: "id" },
        ),
      });
    });
    const sorted = rows.map((f) => f.finding_id).sort();
    const { input } = world([security, events], fake);
    const named: string[][] = [];
    const receipts = await deliverFindingExports({
      ...input,
      findings: rows,
      onRefused: (receipt, id) => named.push([receipt.sink, id]),
    });
    expect(receipts).toMatchObject([
      { sent: 3, refused: 2 },
      { sent: 3, refused: 2 },
    ]);
    expect(named).toEqual([
      ["securityhub", sorted[1]],
      ["eventbridge", sorted[0]],
    ]);
  });

  it("blames no record when the destination refuses everything, and stops at a denied one", async () => {
    const onRefused = vi.fn();
    const off = new Fake(() => jsonAnswer({ __type: "InvalidAccessException" }, 401));
    const { input } = world([security], off);
    expect(await deliverFindingExports({ ...input, onRefused })).toMatchObject([
      { outcome: "failed", sent: 0, refused: 101, unconfirmed: 0, skipped: 0 },
    ]);
    expect(onRefused).not.toHaveBeenCalled();
    expect(off.requests.length).toBeLessThan(25);

    const denied = new Fake(() => jsonAnswer({ __type: "AccessDeniedException" }, 403));
    const w = world([security], denied);
    expect(await deliverFindingExports(w.input)).toMatchObject([{ outcome: "failed", refused: 100, skipped: 1 }]);
    expect(denied.requests).toHaveLength(1);
  });

  it("counts a file whose first answer was lost as sent when the retry finds it written, and goes on to later parts", async () => {
    const written = Object.assign(new Error("exists"), { name: "PreconditionFailed" });
    const { input, send } = world([{ ...files, formats: ["jsonl"] }]);
    send.mockRejectedValueOnce(new Error("socket hang up")).mockRejectedValueOnce(written);
    const many = Array.from({ length: 1001 }, (_, i) => sample(i));
    expect(await deliverFindingExports({ ...input, findings: many })).toMatchObject([{ outcome: "sent", sent: 1001 }]);
    expect(send.mock.calls.map(([c]) => c.input.Key?.slice(-12))).toEqual([
      "000001.jsonl",
      "000001.jsonl",
      "000002.jsonl",
    ]);
  });

  it("keeps each event batch under the request size limit", async () => {
    const long = findings.slice(0, 10).map((f) => ({ ...f, rule_id: "V".repeat(30_000) }));
    const sizes: number[] = [];
    const fake = new Fake((request) => {
      const { Entries } = JSON.parse(request.body.toString()) as { Entries: { Detail: string }[] };
      sizes.push(Entries.reduce((n, e) => n + Buffer.byteLength(e.Detail), 0));
      return jsonAnswer({ FailedEntryCount: 0, Entries: Entries.map(() => ({ EventId: "id" })) });
    });
    const { input } = world([events], fake);
    expect(await deliverFindingExports({ ...input, findings: long })).toMatchObject([{ outcome: "sent", sent: 10 }]);
    expect(sizes.length).toBeGreaterThan(1);
    expect(Math.max(...sizes)).toBeLessThan(262_144);
  });

  it("stops between a failed batch and its retry when the deadline arrives", async () => {
    let calls = 0;
    const fake = new Fake(() => {
      calls += 1;
      return jsonAnswer({ __type: "ThrottlingException" }, 429);
    });
    const { input } = world([security], fake);
    const receipts = await deliverFindingExports({ ...input, stop: () => (calls > 0 ? "deadline" : null) });
    expect(receipts).toMatchObject([{ outcome: "failed", refused: 100, skipped: 1, reason: "deadline" }]);
    expect(calls).toBe(1);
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
