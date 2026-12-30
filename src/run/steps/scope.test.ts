import { gunzipSync } from "node:zlib";
import { DescribeLogStreamsCommand, GetLogEventsCommand, PutLogEventsCommand } from "@aws-sdk/client-cloudwatch-logs";
import { describe, expect, it, vi } from "vitest";
import { makeEstate } from "../../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../../config/load.js";
import { createObsLogger } from "../../log.js";
import type { RunId } from "../../model/index.js";
import { GENESIS_CHAIN_HASH, manifestWithReadObservations, SnapshotManifest, stateKeys } from "../../model/manifest.js";
import { ReceiptObservations } from "../../model/receipt.js";
import { CaseNoticeOutbox } from "../../notify/case-outbox-shapes.js";
import { SELF_CODES } from "../../rules/selfcodes/index.js";
import { INSTANCE, ledgerFor, manifestFor, RUN_A, RUN_B } from "../../state/__fixtures__/fakes.js";
import { canonicalJson } from "../../state/chain.js";
import { StateError } from "../../state/errors.js";
import { StateStore } from "../../state/s3.js";
import { walkChain } from "../../state/verify.js";
import {
  DAY_MS,
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  type Estate,
  installAwsMocks,
  makeOfflineEstate,
} from "../__fixtures__/estate.js";
import { type Composition, compositionOf } from "../composition.js";
import { runLifecycle, type StepContext } from "../lifecycle.js";
import { buildStages } from "../stages.js";
import { ledgerIssueSignals, readScanChain } from "./scope.js";

const ACCOUNT = "111122223333";
const PIN: RunId = "0ZZZZZZZZZZZZZZZZZZZZZZZZZ";

describe("bounded scan history reads", () => {
  const ctx = {
    run: { clock: { sleep: () => Promise.resolve(), now: () => 0 } },
    deadline: { remaining: () => 2_000 },
    signal: new AbortController().signal,
  } as unknown as StepContext;
  const entry = (run_id: RunId) => ({ run_id, manifest: true, post: false, started: true });

  it("recovers a passing 5xx before the walk reads the next link", async () => {
    const manifest = manifestFor(RUN_A);
    const getManifest = vi
      .fn()
      .mockRejectedValueOnce(Object.assign(new Error("retry"), { $metadata: { httpStatusCode: 503 } }))
      .mockResolvedValue(manifest);
    const { walk, unread } = await readScanChain(ctx, { getManifest }, [entry(RUN_A)], null);
    expect(getManifest).toHaveBeenCalledTimes(2);
    expect(walk.links.map((link) => link.run_id)).toEqual([RUN_A]);
    expect(unread).toEqual([]);
  });

  it.each([
    ["missing object", null],
    ["digest mismatch", new StateError("STATE_OBJECT_INVALID", "fixture chain digest does not match")],
    ["bad signature", Object.assign(new Error("fixture signature refused"), { name: "BadSignature" })],
  ] as const)("preserves a %s refusal and still reads the next record", async (_name, failure) => {
    const getManifest = vi.fn((id: RunId) => {
      if (id === RUN_A) return Promise.resolve(manifestFor(RUN_A));
      return failure === null ? Promise.resolve(null) : Promise.reject(failure);
    });
    const listing = [entry(RUN_B), entry(RUN_A)];
    const original = await walkChain({ getManifest }, listing);
    expect(original.unreadable).toEqual([RUN_B]);
    getManifest.mockClear();
    const { walk, unread } = await readScanChain(ctx, { getManifest }, listing, null);
    expect(walk).toEqual(original);
    expect(unread.map((gap) => gap.run_id)).toEqual([RUN_B]);
    expect(getManifest.mock.calls).toEqual([
      [RUN_B, ctx.signal],
      [RUN_A, ctx.signal],
    ]);
  });

  it("preserves a broken link between two individually readable manifests", async () => {
    const getManifest = vi.fn((id: RunId) => Promise.resolve(manifestFor(id, { prev_chain_hash: GENESIS_CHAIN_HASH })));
    const listing = [entry(RUN_B), entry(RUN_A)];
    const original = await walkChain({ getManifest }, listing);
    expect(original.verdict.ok).toBe(false);
    getManifest.mockClear();
    const { walk, unread } = await readScanChain(ctx, { getManifest }, listing, null);
    expect(walk).toEqual(original);
    expect(unread).toEqual([]);
    expect(getManifest.mock.calls).toEqual([
      [RUN_B, ctx.signal],
      [RUN_A, ctx.signal],
    ]);
  });
});

// Resilience 3.6, to: the run ledger's read refuses a flooded or future-dated stream and finds a rewritten one, and the
// run raises each as its own critical code. Before this, the reader skipped them correctly and said nothing.
describe("ledgerIssueSignals: what the ledger read refused, as self findings", () => {
  it("raises one signal per issue, with the reader's code, the stream's run id and the closed reason word", () => {
    const signals = ledgerIssueSignals(
      [
        { code: "RUN_RECORD_INVALID", reason: "future_run_id", run_id: PIN },
        { code: "LEDGER_STREAM_FLOODED", reason: "flooded", run_id: "01K4M0000000000000000000AA" },
        { code: "LEDGER_REWRITE", reason: "rewritten", run_id: "01K4M0000000000000000000AB" },
        { code: "RUN_RECORD_INVALID", reason: "future_finished", run_id: "01K4M0000000000000000000AC" },
      ],
      ACCOUNT,
    );
    expect(signals).toEqual([
      { code: "RUN_RECORD_INVALID", account: ACCOUNT, subject: PIN, facts: { reason: "future_run_id" } },
      {
        code: "LEDGER_STREAM_FLOODED",
        account: ACCOUNT,
        subject: "01K4M0000000000000000000AA",
        facts: { reason: "flooded" },
      },
      {
        code: "LEDGER_REWRITE",
        account: ACCOUNT,
        subject: "01K4M0000000000000000000AB",
        facts: { reason: "rewritten" },
      },
      {
        code: "RUN_RECORD_INVALID",
        account: ACCOUNT,
        subject: "01K4M0000000000000000000AC",
        facts: { reason: "future_finished" },
      },
    ]);
    expect(ledgerIssueSignals([], ACCOUNT)).toEqual([]);
  });

  it("raises codes the self-code table carries as critical and pages", () => {
    for (const code of ["LEDGER_REWRITE", "LEDGER_STREAM_FLOODED", "RUN_RECORD_INVALID"] as const) {
      expect(SELF_CODES[code], code).toMatchObject({
        band: ["critical", "critical"],
        runbook: "R-run-forged",
        channel: "pager",
      });
    }
  });
});

describe("end to end: a far-future stream planted in the ledger is reported, not just skipped (F7)", () => {
  const log = createObsLogger({ level: "silent" });

  async function run(estate: Estate, index: number, inspect?: (c: Composition) => void): Promise<string> {
    installAwsMocks(estate.clock, estate.scenario);
    const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
    const result = await runLifecycle({
      config: loadConfig({ paths, env: {}, needs: NEEDS_RUN }),
      log,
      env: ENV,
      paths,
      clock: estate.clock,
      random: deterministicRandom("rs01"),
      ...buildStages(estate.deps(index)),
    });
    inspect?.(compositionOf(result.artifacts));
    return result.run_id;
  }

  function boardFindings(estate: Estate, runId: string): { code?: unknown; reason?: unknown }[] {
    const board = estate.bucket.objects.get(stateKeys.findings(INSTANCE, runId));
    if (board === undefined) return [];
    const doc = JSON.parse(gunzipSync(board).toString("utf8")) as { findings: { facts?: Record<string, unknown> }[] };
    return doc.findings.map((f) => ({ code: f.facts?.code, reason: f.facts?.reason }));
  }

  it("a signed install without legacy operators or an anchor does not probe the retired credential ledger", async () => {
    const estate = makeOfflineEstate({ signed: true });
    const key = stateKeys.consoleOperatorsHead(INSTANCE);
    estate.bucket.failGet = (k) => (k === key ? Object.assign(new Error("denied"), { name: "AccessDenied" }) : null);
    const id = await run(estate, 1, (c) => {
      expect(c.authority?.state.status).toBe("folded");
      expect(c.signals.map((s) => s.code)).not.toContain("ENROLMENTS_CHAIN_BROKEN");
      expect(c.operators?.operators).toEqual([]);
    });
    expect(estate.bucket.trace).not.toContain(`s3:get ${key}`);
    const stored = SnapshotManifest.parse(estate.bucket.getJson(stateKeys.manifest(INSTANCE, id)));
    expect(stored.enrolments_head).toBeNull();
    const anchor = {
      enrolments_head: "E-01J9Q7ZZZZZZZZZZZZZZZZZZZZ",
      enrolments_count: 1,
      enrolments_head_hash: "a".repeat(64),
    };
    estate.bucket.putJson(stateKeys.manifest(INSTANCE, id), { ...stored, ...anchor });
    estate.clock.advance(DAY_MS);
    await run(estate, 2, (c) => {
      expect(c.signals).toContainEqual(
        expect.objectContaining({ code: "ENROLMENTS_CHAIN_BROKEN", subject: "unreadable" }),
      );
      expect(c.enrolments?.head).toBe(anchor.enrolments_head);
    });
  });

  it("binds the ledger, delivery book and anchor reads to the step's signal", async () => {
    const estate = makeOfflineEstate();
    const prior = await run(estate, 1);
    estate.clock.advance(DAY_MS);
    const send = vi.spyOn(estate.group.client, "send");
    const bytes = vi.spyOn(StateStore.prototype, "getBytes");
    const manifest = vi.spyOn(StateStore.prototype, "getManifest");
    await run(estate, 2);
    const bound = { abortSignal: expect.any(AbortSignal) };
    expect(send).toHaveBeenCalledWith(expect.any(DescribeLogStreamsCommand), bound);
    expect(send).toHaveBeenCalledWith(expect.any(GetLogEventsCommand), bound);
    // The run's own record is written by a ledger no step deadline can cut off.
    const writes = send.mock.calls.filter(([command]) => command instanceof PutLogEventsCommand);
    expect(writes.length).toBeGreaterThan(0);
    for (const call of writes) expect(call[1]).toBeUndefined();
    const book = stateKeys.delivery({ instance_id: INSTANCE, profile: "full" });
    expect(bytes).toHaveBeenCalledWith(book, undefined, expect.any(AbortSignal));
    expect(manifest).toHaveBeenCalledWith(prior, expect.any(AbortSignal));
  });

  it("raises a case alert that ran out of tries, and reads on past a record it cannot read", async () => {
    const estate = makeOfflineEstate();
    await run(estate, 1);
    const key = stateKeys.caseNoticeOutbox(INSTANCE);
    // An hour before the next daily run.
    const at = new Date(estate.clock.now() + DAY_MS - 3_600_000).toISOString();
    const row = {
      id: "1".repeat(64),
      source_run_id: RUN_A,
      source_profile: "full",
      case_id: "a".repeat(64),
      case_sha256: "b".repeat(64),
      kind: "under_attack",
      since: at,
      detected_at: at,
      severity: "critical",
      committed_at: at,
      state: "failed",
      attempt_at: at,
      tries: Array.from({ length: 8 }, () => ({ at, outcome: "send_failed" })),
    };
    const outbox = { v: 1, rows: [row], checked: [], closed: [], discovery: "complete", cursors: {} };
    estate.bucket.putJson(key, CaseNoticeOutbox.parse(outbox));
    estate.clock.advance(DAY_MS);
    const raised = (c: Composition) => c.signals.filter((s) => s.subject?.startsWith("case_alert."));
    await run(estate, 2, (c) => {
      expect(raised(c)).toEqual([
        expect.objectContaining({ code: "REPORT_WITHHELD", subject: "case_alert.email.failed" }),
      ]);
    });
    estate.bucket.objects.set(key, Buffer.from("{broken"));
    estate.clock.advance(DAY_MS);
    await run(estate, 3, (c) => expect(raised(c)).toEqual([]));
  }, 60_000);

  it("records a refused baseline listing and proceeds to cloud collection", async () => {
    const estate = makeOfflineEstate();
    vi.spyOn(StateStore.prototype, "listRuns").mockRejectedValue(
      Object.assign(new Error("fixture denial"), { name: "AccessDenied" }),
    );
    const current = await run(estate, 1);
    const manifest = SnapshotManifest.parse(estate.bucket.getJson(stateKeys.manifest(INSTANCE, current)));
    expect(manifest).toMatchObject({ state: "PARTIAL", baseline_status: "NONE" });
    expect(manifest.coverage.receipts).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          collector: "selfcheck",
          status: "FAILED",
          errors: [expect.objectContaining({ api: "s3:ListObjectsV2", code: "AccessDenied" })],
        }),
        expect.objectContaining({ collector: "ec2", status: "OK" }),
      ]),
    );
  }, 120_000);

  it.each(["snapshot", "board", "shown"] as const)(
    "continues after a denied baseline %s read",
    async (part) => {
      const estate = makeOfflineEstate();
      const prior = await run(estate, 1);
      estate.clock.advance(DAY_MS);
      const snapshot = StateStore.prototype.getBaselineSnapshot;
      const board = StateStore.prototype.getFindings;
      const shown = StateStore.prototype.getDashboardRunInput;
      const denial = Object.assign(new Error("fixture denial"), { name: "AccessDenied" });
      if (part === "snapshot")
        vi.spyOn(StateStore.prototype, "getBaselineSnapshot").mockImplementation(function (this: StateStore, id, pin) {
          return id === prior && pin === undefined ? Promise.reject(denial) : snapshot.call(this, id, pin);
        });
      if (part === "board")
        vi.spyOn(StateStore.prototype, "getFindings").mockImplementation(function (this: StateStore, id) {
          return id === prior ? Promise.reject(denial) : board.call(this, id);
        });
      if (part === "shown")
        vi.spyOn(StateStore.prototype, "getDashboardRunInput").mockImplementation(function (this: StateStore, id) {
          return id === prior ? Promise.reject(denial) : shown.call(this, id);
        });
      const current = await run(estate, 2);
      const manifest = SnapshotManifest.parse(estate.bucket.getJson(stateKeys.manifest(INSTANCE, current)));
      expect(manifest).toMatchObject({ state: "PARTIAL", baseline_status: "NONE" });
      expect(manifest.coverage.receipts).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            collector: "selfcheck",
            status: "FAILED",
            errors: [expect.objectContaining({ api: "s3:GetObject", code: "AccessDenied" })],
          }),
          expect.objectContaining({ collector: "ec2", status: "OK" }),
        ]),
      );
    },
    120_000,
  );

  it("withholds a replacement revocation history when the previous seal cannot be verified", async () => {
    const estate = makeOfflineEstate();
    const prior = await run(estate, 1);
    expect(estate.bucket.objects.has(stateKeys.revocations(INSTANCE, prior))).toBe(true);
    estate.bucket.objects.delete(stateKeys.objects(INSTANCE, prior));
    estate.clock.advance(DAY_MS);
    const current = await run(estate, 2, (c) => {
      expect(c.notes).not.toContain("BASELINE_UNREAD");
      expect(c.notes).toContain("SCOPE_STATE_UNREAD");
      expect(c.diff?.counts.unchanged).toBeGreaterThan(0);
    });
    const manifest = SnapshotManifest.parse(estate.bucket.getJson(stateKeys.manifest(INSTANCE, current)));
    expect(manifest.state).not.toBe("COMPLETE");
    expect(estate.bucket.objects.has(stateKeys.revocations(INSTANCE, current))).toBe(false);
    expect(estate.bucket.getJson(stateKeys.resolvedIndex(INSTANCE))).toMatchObject({ run_id: current });
    expect(boardFindings(estate, current).some((f) => f.code === "COVERAGE_GAP")).toBe(true);
  });

  it("records a malformed run manifest and continues scanning", async () => {
    const estate = makeOfflineEstate();
    const older = await run(estate, 1);
    estate.clock.advance(DAY_MS);
    const damaged = await run(estate, 2);
    const damagedKey = stateKeys.manifest(INSTANCE, damaged);
    estate.bucket.objects.set(damagedKey, Buffer.from("{broken"));
    // The next run has a valid older manifest to inspect independently of the gap.
    expect(estate.bucket.getJson(stateKeys.manifest(INSTANCE, older))).toMatchObject({ run_id: older });
    estate.clock.advance(DAY_MS);
    const current = await run(estate, 3);
    const record = estate.bucket.getJson(stateKeys.manifest(INSTANCE, current));
    const output = manifestWithReadObservations(
      SnapshotManifest.parse(record),
      ReceiptObservations.parse(estate.bucket.getJson(stateKeys.readObservations(INSTANCE, current))),
    );
    expect(output.coverage.receipts).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          status: "FAILED",
          read_observations: [expect.objectContaining({ subject: `manifest/${damaged}`, status: "unread" })],
        }),
        expect.objectContaining({ collector: "ec2", status: "OK" }),
      ]),
    );
    expect(boardFindings(estate, current)).toEqual(
      expect.arrayContaining([expect.objectContaining({ code: "RUN_CHAIN_BROKEN" })]),
    );
  }, 120_000);

  it("raises RUN_RECORD_INVALID for a future stream in the current ULID digit", async () => {
    const estate = makeOfflineEstate();
    const first = await run(estate, 1);
    expect(boardFindings(estate, first).map((f) => f.code)).not.toContain("RUN_RECORD_INVALID");

    // The largest name in the current digit sorts ahead of every legitimate stream in the listing.
    estate.group.streams.set(`${INSTANCE}/${PIN}`, [canonicalJson(ledgerFor(PIN, GENESIS_CHAIN_HASH))]);
    estate.clock.advance(DAY_MS);
    const second = await run(estate, 2);
    const raised = boardFindings(estate, second).filter((f) => f.code === "RUN_RECORD_INVALID");
    expect(raised).toHaveLength(1);
    expect(raised[0]?.reason).toBe("future_run_id");
    // And the run still chained from the honest head: the planted stream never became one.
    expect(second).not.toBe(PIN);
  }, 120_000);
});
