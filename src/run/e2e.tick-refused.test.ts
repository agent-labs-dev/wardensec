import { Writable } from "node:stream";
import { gzipSync } from "node:zlib";
import { describe, expect, it, vi } from "vitest";
import { laneEventContext } from "../cli/lane.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { OTHER_PUBLISHED_CERT, PUBLISHED_CERT } from "../fieldpolicy/__fixtures__/certificate.js";
import { objectLine, parseLaneMessage } from "../lane/event.js";
import { createObsLogger } from "../log.js";
import {
  type EvidenceRecord,
  type Finding,
  findingIdFor,
  fingerprintFor,
  type Region,
  type RunId,
} from "../model/index.js";
import { rulesForPacks } from "../rules/index.js";
import { readHeldState } from "../state/held.js";
import { StateStore } from "../state/s3.js";
import { cluster, ESTATE_CONFIG_YAML, HOME_REGION, HUB, makeOfflineEstate } from "./__fixtures__/estate.js";
import { liveRun } from "./__fixtures__/live-runs.js";
import { tickFields } from "./lifecycle.js";
import { heldKinds, stateKinds } from "./steps/rules.js";
import { TICK_PERIOD_MS, type TickCall } from "./tick.js";
import { serialiseTickRecords, tickRecordsKey } from "./tick-records.js";
import { hourlyRules, runTickWork } from "./tick-work.js";

// The live day's cluster through a full scan, a five-minute check and the change check it hands its record to. The
// cluster carries what every install's does: the CA in its published bundle, the apiserver's client certificate, and
// Warden's own signed release, immutable in its namespace; beside them, one key planted in a pod's env. V-001 files the
// key on every check. Then one finding past the contract rides beside the rule's own (`twin`): each check refuses that
// one alone and names it, the rule's other findings stand, and the five-minute check says it refused a finding, not
// that a rule errored.

const TIMEOUT = 240_000;
const OTHER_KEY = "ffffffffffffffffffffffffffffffff";
const LONG_NOTE = "Declined value counted in the facts. ".repeat(6).trim();
const state = { twin: false };

vi.mock("../rules/core/V-001.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../rules/core/V-001.js")>();
  // A second credential's finding whose coverage note runs past the contract's bound: the shape the live day refused.
  const twin = (f: Finding): Finding => {
    const fingerprint = fingerprintFor("V-001", 1, [`fp:${OTHER_KEY}`]);
    return {
      ...f,
      fingerprint,
      finding_id: findingIdFor(fingerprint),
      facts: { ...f.facts, credential_h: OTHER_KEY },
      coverage_note: LONG_NOTE,
    };
  };
  const V001 = {
    ...real.V001,
    evaluate: (ctx: Parameters<typeof real.V001.evaluate>[0]) => {
      const out = real.V001.evaluate(ctx);
      const first = out.find((f) => f.facts.detector === "aws_access_key_id");
      return state.twin && first !== undefined ? [...out, twin(first)] : out;
    },
  };
  return { ...real, V001 };
});

interface Line {
  msg?: string;
  [k: string]: unknown;
}

function capture() {
  const lines: Line[] = [];
  const log = createObsLogger({
    level: "info",
    destination: new Writable({
      write: (chunk, _e, cb) => {
        for (const text of String(chunk).split("\n")) if (text.trim() !== "") lines.push(JSON.parse(text) as Line);
        cb();
      },
    }),
  });
  return { log, lines };
}

// The live day's ConfigMaps: one of each kind V-001 declines.
function liveDayCluster() {
  return cluster(true).set("/api/v1/configmaps", [
    {
      apiVersion: "v1",
      kind: "ConfigMap",
      metadata: { name: "kube-root-ca.crt", namespace: "payments", uid: "u-day-1" },
      data: { "ca.crt": PUBLISHED_CERT },
    },
    {
      apiVersion: "v1",
      kind: "ConfigMap",
      metadata: { name: "extension-apiserver-authentication", namespace: "kube-system", uid: "u-day-2" },
      data: { "requestheader-client-ca-file": OTHER_PUBLISHED_CERT },
    },
    {
      apiVersion: "v1",
      kind: "ConfigMap",
      metadata: { name: "wardensec-release", namespace: "wardensec", uid: "u-day-3" },
      immutable: true,
      data: { "bundle.sig": "Wm4vK7pQ2xR9tY3uW8eA1sD5fG6hJ0kN", "manifest.sig": "Hq3vB8pL1xR6tY2uW9eA4sD7fG5hJ0kZ" },
    },
  ]);
}

// One role write in the lane's object for the window, made the way the drain makes it.
function laneObject(at: number): { key: string; body: Uint8Array } {
  const iso = new Date(at).toISOString().replace(/\.\d{3}Z$/u, "Z");
  const p = parseLaneMessage(
    JSON.stringify({
      version: "0",
      id: "a1b2c3d4-0000-4000-8000-000000000071",
      "detail-type": "AWS API Call via CloudTrail",
      source: "aws.iam",
      account: HUB,
      time: iso,
      region: HOME_REGION,
      resources: [],
      detail: {
        eventVersion: "1.09",
        eventID: "00000000-0000-4000-8000-000000000071",
        eventTime: iso,
        eventName: "AttachRolePolicy",
        eventSource: "iam.amazonaws.com",
        awsRegion: HOME_REGION,
        readOnly: false,
        recipientAccountId: HUB,
        userIdentity: { type: "AssumedRole", arn: `arn:aws:sts::${HUB}:assumed-role/ops/alice` },
        requestParameters: { roleName: "deploy", policyArn: "arn:aws:iam::aws:policy/ReadOnlyAccess" },
      },
    }),
    { accounts: new Set([HUB]), regions: new Set([HOME_REGION]) },
  );
  if (!p.ok) throw new Error(`fixture rejected: ${p.reason}`);
  const d = new Date(at);
  const pad = (n: number) => String(n).padStart(2, "0");
  const hour = `${d.getUTCFullYear()}/${pad(d.getUTCMonth() + 1)}/${pad(d.getUTCDate())}/${pad(d.getUTCHours())}`;
  const stamp = iso.replace(/[-:]/gu, "");
  return {
    key: `events/${hour}/${stamp}-0a0b0c0d-0000.ndjson.gz`,
    body: gzipSync(Buffer.from(objectLine(p.event, { queue: "lane", messageId: "m-71" }), "utf8")),
  };
}

const v001 = (fs: readonly Finding[]) => fs.filter((f) => f.rule_id === "V-001" && f.state !== "RESOLVED");
const refusedOn = (lines: readonly Line[]) =>
  (lines.find((l) => l.msg === "rules.totals")?.rejections ?? []) as {
    rule: string;
    finding: string;
    invariants: string[];
    fields: string[];
  }[];

async function day(twin: boolean) {
  state.twin = twin;
  const estate = makeOfflineEstate();
  estate.transport = liveDayCluster();
  const config = loadConfig({
    paths: makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML }),
    env: {},
    needs: NEEDS_RUN,
  });
  const scan = capture();
  const full = await liveRun(estate, 1, { log: scan.log });
  expect(full.state).not.toBe("FAILED");

  // The five-minute check: the lane's role write, the refresh that reads back the key's pod, and the rules over the held
  // full scan with that record laid over it.
  estate.clock.advance(10 * 60_000);
  const now = estate.clock.now();
  const store = new StateStore({
    s3: estate.bucket.client,
    bucket: config.config.state.bucket,
    instance_id: config.config.instance_id,
    log: scan.log,
  });
  const mark = Math.floor(now / TICK_PERIOD_MS) * TICK_PERIOD_MS;
  const call: TickCall = {
    mark,
    window: { from: mark - TICK_PERIOD_MS, to: mark },
    in_process: false,
    signal: new AbortController().signal,
  };
  const lane = laneObject(mark - 2 * 60_000);
  const pod = full.artifacts.evidence.find(
    (r) => r.kind === "k8s.pod" && Object.keys(r.fingerprints).some((p) => p.includes(".env[")),
  ) as EvidenceRecord;
  expect(pod).toBeDefined();
  const rules = rulesForPacks(config.policy.rules.packs);
  const kinds = new Set([...heldKinds(rules), ...stateKinds(rules)]);
  const held = await readHeldState(store, await store.getLedgerHead(), new Date(now), kinds);
  expect(held.status).toBe("read");
  const work = await runTickWork(
    {
      clock: estate.clock,
      log: scan.log,
      run_id: full.run_id as RunId,
      hub: { account: HUB as never, region: HOME_REGION as Region },
      lane: {
        list: (prefix) => Promise.resolve([lane.key].filter((k) => k.startsWith(prefix))),
        get: () => Promise.resolve(lane.body),
      },
      scope: () =>
        Promise.resolve({
          regions_by_account: held.status === "read" ? held.regions_by_account : {},
          clusters: held.status === "read" ? held.clusters : [],
          held: held.status === "read" ? held : null,
        }),
      families: ["write_sample"],
      recon: false,
      eventContext: laneEventContext(config, HUB, [HUB], "1"),
      describe: () => Promise.resolve({ outcome: "found" as const, record: pod }),
      rules: hourlyRules(config, "1"),
      publish: async (rec) => {
        await store.putBytesOnce(
          `${store.prefix}/${tickRecordsKey(rec.cycle)}`,
          Buffer.from(serialiseTickRecords(rec), "utf8"),
          "application/json",
        );
        return true;
      },
    },
    call,
  );

  // The change check the tick hands its record to.
  estate.clock.advance(60_000);
  const check = capture();
  const change = await liveRun(estate, 2, {
    again: true,
    profile: "log",
    log: check.log,
    tick: { mark, window: call.window, fresh: 1, last_triggered_mark: null },
  });
  return { full, scan, work, change, check };
}

describe("one finding past the rule output contract, on every check", () => {
  it(
    "the live day's cluster: V-001 files the planted key on the full scan, and the five-minute check is ok",
    async () => {
      const { full, scan, work } = await day(false);
      // The five-minute check over the held scan names no rule and refuses nothing.
      const line = tickFields(work);
      expect(line.rules_failed).toEqual([]);
      expect(line.findings_rejected).toEqual([]);
      expect(work.reasons).not.toContain("rules_errored");
      expect(work.reasons).not.toContain("findings_rejected");
      const filed = v001(full.artifacts.findings);
      expect(filed.map((f) => f.facts.detector)).toContain("aws_access_key_id");
      expect(filed.every((f) => (f.coverage_note ?? "").length <= 200)).toBe(true);
      expect(refusedOn(scan.lines)).toEqual([]);
    },
    TIMEOUT,
  );

  it(
    "refuses the one finding alone and names it on the full scan, the five-minute check and the change check",
    async () => {
      const { full, scan, work, change, check } = await day(true);
      const twinId = findingIdFor(fingerprintFor("V-001", 1, [`fp:${OTHER_KEY}`]));
      // The full scan: the rule's own finding is filed, the one past the contract is not, and the record names it with
      // the field the schema refused.
      const filed = v001(full.artifacts.findings);
      expect(filed.map((f) => f.facts.detector)).toContain("aws_access_key_id");
      expect(filed.map((f) => f.finding_id)).not.toContain(twinId);
      expect(refusedOn(scan.lines)).toEqual([
        { rule: "V-001", finding: twinId, invariants: ["CONTRACT"], fields: ["coverage_note"] },
      ]);
      // The five-minute check: no rule failed; the one refusal is named apart from rule errors.
      const line = tickFields(work);
      expect(line.rules_failed).toEqual([]);
      expect(line.findings_rejected).toEqual([
        { rule: "V-001", finding: twinId, invariants: ["CONTRACT"], fields: ["coverage_note"] },
      ]);
      expect(work.reasons).toContain("findings_rejected");
      expect(work.reasons).not.toContain("rules_errored");
      expect(work.rules?.state?.findings ?? 0).toBeGreaterThan(0);
      // The change check that lays the tick's record over the held scan refuses it the same way, and names it.
      expect(change.state).not.toBe("FAILED");
      expect(refusedOn(check.lines).filter((r) => r.rule === "V-001")).toEqual([
        { rule: "V-001", finding: twinId, invariants: ["CONTRACT"], fields: ["coverage_note"] },
      ]);
    },
    TIMEOUT,
  );
});
