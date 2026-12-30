import {
  type CloudWatchLogsClient,
  DescribeLogStreamsCommand,
  type GetLogEventsCommand,
} from "@aws-sdk/client-cloudwatch-logs";
import { describe, expect, it } from "vitest";
import { FLOORS } from "../authority/kernel/classes.js";
import { setupCommitment } from "../authority/kernel/genesis.js";
import { exceptionHashes } from "../authority/kernel/kinds/exceptions.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { ownTrust, trustHashes } from "../authority/kernel/trust.js";
import { stateSha256 } from "../authority/lkg.js";
import { readBeforeDeadline, readRunFactsJoined } from "../authority/read-deadline.js";
import { NO_RUN_FACTS } from "../authority/run-facts.js";
import { s3Client } from "../awslite/s3.js";
import { retirementS3 } from "../awslite/s3-retirement.js";
import { publicationSdkRuns } from "../cli/publication-reader.js";
import type { RunLedgerRecord } from "../model/ledger.js";
import { GENESIS_CHAIN_HASH } from "../model/manifest.js";
import type { RunId, Sha256Hex } from "../model/primitives.js";
import { runsReader, sdkRunLedger } from "../run/authority.js";
import { ulid } from "../run/lifecycle.js";
import { ledgerFor } from "../state/__fixtures__/fakes.js";
import { LEDGER_RETENTION_DAYS } from "../state/verify.js";
import { Bucket } from "../testing/__fixtures__/awslite-bucket.js";
import { DAY, HOUR, INSTANCE, iso, keeperId, Ledger, MIN, newKey, SETUP_CODE } from "../testing/authority-ledger.js";
import { Clock, capture, envelopeOf, notaryConfig } from "./__fixtures__/notary.js";
import { createNotary, readAndFold } from "./handler.js";
import { awsStore, GENESIS_COMMITMENT_TAG } from "./store.js";

// The run history only decides whether a change signed in the first week gets the first-week wait. Its log group keeps a
// record for 400 days, and a scan that stops early can leave a stream without one. A history with a gap proves no
// first week, and the notary judges by the normal wait. Everything here goes through the real store, the real readers of
// the run history and the real notary, over an in-memory bucket and log group.

const K1 = keeperId(1);
const GROUP = `/wardensec/ledger/${INSTANCE}`;
const CREDS = {
  accessKeyId: "ASIAEXAMPLEEXAMPLE01",
  secretAccessKey: "secretsecretsecretsecretsecretsecretsecr",
  sessionToken: "sessiontokensessiontoken",
};

interface Event {
  readonly message: string;
  readonly ingestionTime: number;
}

/** The run history's log group: events leave it after its retention, and their streams stay behind or go too. */
class RunLog {
  readonly streams = new Map<string, Event[]>();
  emptyFirstPage = false;
  readonly ids: RunId[] = [];
  constructor(
    readonly clock: Clock,
    readonly expired: "stream stays" | "stream goes" = "stream goes",
  ) {}

  private held(name: string): Event[] {
    const since = this.clock.t - LEDGER_RETENTION_DAYS * DAY;
    return (this.streams.get(name) ?? []).filter((e) => e.ingestionTime >= since);
  }

  private listed(prefix: string): string[] {
    return [...this.streams]
      .filter(([name]) => name.startsWith(prefix))
      .filter(([name, all]) => this.expired === "stream stays" || all.length === 0 || this.held(name).length > 0)
      .map(([name]) => name)
      .sort();
  }

  readonly client = {
    describeLogStreams: (group: string, o: { logStreamNamePrefix?: string; limit?: number }, token: unknown) => {
      expect(group).toBe(GROUP);
      const names = this.listed(o.logStreamNamePrefix ?? "");
      const from = typeof token === "string" ? Number(token) : 0;
      const to = from + (o.limit ?? 50);
      return Promise.resolve({
        items: names.slice(from, to).map((logStreamName) => ({ logStreamName })),
        next: to < names.length ? String(to) : null,
      });
    },
    getLogEvents: (group: string, stream: string, o: { limit?: number }, token: string | null) => {
      if (this.emptyFirstPage && token === null)
        return Promise.resolve({ events: [], nextForwardToken: "continue", nextBackwardToken: null });
      if (this.emptyFirstPage) expect(token).toBe("continue");
      expect(group).toBe(GROUP);
      const events = this.held(stream).slice(0, o.limit);
      return Promise.resolve({
        events: events.map((e) => ({ ...e, timestamp: e.ingestionTime })),
        nextForwardToken: null,
        nextBackwardToken: null,
      });
    },
  } as unknown as NonNullable<Parameters<typeof awsStore>[3]>;

  /** The same log through the AWS client that the scan, the console and the command line use. */
  readonly sdk = {
    send: async (cmd: DescribeLogStreamsCommand | GetLogEventsCommand) => {
      if (cmd instanceof DescribeLogStreamsCommand) {
        const { logGroupName = "", nextToken = null, ...o } = cmd.input;
        const page = await this.client.describeLogStreams(logGroupName, o as never, nextToken);
        return { logStreams: page.items, nextToken: page.next ?? undefined };
      }
      const { logGroupName = "", logStreamName = "", limit, nextToken = null } = cmd.input;
      return await this.client.getLogEvents(logGroupName, logStreamName, { limit }, nextToken);
    },
  } as unknown as CloudWatchLogsClient;

  /** One scan's record, chained to `prev`, as AWS took it in at `at`; the head for the next one. */
  scan(at: number, prev: Sha256Hex, state: RunLedgerRecord["state"] = "COMPLETE"): Sha256Hex {
    const id = ulid(at - MIN) as RunId;
    const record = ledgerFor(id, prev, { state });
    this.ids.push(id);
    this.streams.set(`${INSTANCE}/${id}`, [{ message: JSON.stringify(record), ingestionTime: at }]);
    return record.chain_hash;
  }

  /** One full scan a day, from the day of the first signature through `last`. */
  daily(start: number, last: number, o: { state?: RunLedgerRecord["state"]; missed?: number } = {}): void {
    let prev = GENESIS_CHAIN_HASH as Sha256Hex;
    for (let day = 0; day <= last; day += 1) {
      const at = start + day * DAY + HOUR;
      // The scan of this day made its log stream and then could not write into it.
      if (day === o.missed) this.empty(at - MIN);
      else prev = this.scan(at, prev, o.state);
    }
  }

  /** A log stream with a run's name and nothing in it. */
  empty(named: number): void {
    this.streams.set(`${INSTANCE}/${ulid(named)}`, []);
  }

  /** A log stream with a run's name whose first event is no record of that run. */
  other(named: number, at: number, message: string): void {
    this.streams.set(`${INSTANCE}/${ulid(named)}`, [{ message, ingestionTime: at }]);
  }
}

/** One approver with a second passkey, `day` days after the first signature; `log` fills the run history. */
function estate(
  day: number,
  fill: (log: RunLog, start: number) => void,
  o: { expired?: "stream stays" | "stream goes"; choice?: boolean; noLog?: boolean } = {},
) {
  const L = new Ledger();
  const start = L.t;
  const a = newKey(K1);
  const spare = newKey(K1);
  L.genesis([a, spare]);
  const clock = new Clock(start);
  const config = notaryConfig(o.noLog ? {} : { ledger_group: GROUP });
  const bucket = new Bucket(config.bucket);
  bucket.clock = clock.now;
  const log = new RunLog(clock, o.expired);
  fill(log, start);
  if (o.choice) {
    L.wait(3 * DAY + 2 * HOUR);
    L.put("accept_class", K1, choiceOn(L.t, log.ids[3] as RunId), { key: a });
  }
  for (const v of L.hub) {
    clock.t = v.lm;
    bucket.put(v.key, Buffer.from(v.bytes as Uint8Array).toString("utf8"));
  }
  L.wait(start + day * DAY + 2 * HOUR - L.t);
  clock.t = L.t;
  const opts = {
    region: "eu-west-1",
    credentials: () => CREDS,
    transport: bucket.transport,
    now: () => new Date(clock.t),
  };
  const iam = {
    listRoleTags: () =>
      Promise.resolve({
        items: [{ key: GENESIS_COMMITMENT_TAG, value: setupCommitment(SETUP_CODE) ?? "" }],
        next: null,
      }),
  };
  const store = awsStore(s3Client(opts), iam, config, log.client, retirementS3(opts));
  const out = capture(clock);
  const deps = { config, store, now: clock.now, log: out.log, metric: out.metric };
  const notary = createNotary(deps);
  const sign = async (kind: keyof typeof RECORDS) => {
    const made = RECORDS[kind](L, spare.credential_id);
    const p = L.put(made.kind, K1, made.fields, { key: a, link: made.floats ? "anchor" : "prev" });
    clock.t = p.lm;
    return await notary({ op: "submit", record: envelopeOf(p) });
  };
  return { start, log, deps, sign, lines: () => out.lines.map((l) => JSON.parse(l) as Record<string, unknown>) };
}

// A choice that hides three findings, signed on the board of the scan `basis`.
function choiceOn(at: number, basis: RunId): Record<string, Json> {
  const made = { rule_id: "V-021", facts: { check: "role_unused", days: 120 }, max_severity: "medium" };
  return {
    class: made,
    reason: "Unused roles in the sandbox",
    expires: iso(Math.floor(at / 1000) * 1000 + 80 * DAY),
    effect: {
      class: "quiet",
      ...exceptionHashes(made as never),
      basis: { run_id: basis, report_hash: "e".repeat(64) },
      quiets: ["a1", "a2", "a3"],
      quiets_total: 3,
      ceiling: 3,
    },
  };
}

// The five decisions that must never wait for a log.
const RECORDS = {
  Pause: () => ({ kind: "defend.pause", floats: true, fields: { reason: "Hold." } }),
  Freeze: (_L: Ledger, spare: string) => ({
    kind: "credential.freeze",
    floats: true,
    fields: { credential_id: spare, reason: "suspect" },
  }),
  "a release": () => ({
    kind: "release.adopt",
    floats: false,
    fields: {
      version: "1.0.1",
      release_sha256: "2".repeat(64),
      kernel_sha256: "b".repeat(64),
      trust: { ...trustHashes(ownTrust([])) } as Record<string, Json>,
    },
  }),
  "a new approver": (L: Ledger) => ({
    kind: "keeper.invite",
    floats: false,
    fields: {
      person: { keeper_id: keeperId(2), email_hmac: "b".repeat(64), display: "CD" },
      expires: iso(L.t + 6 * DAY),
    },
  }),
  "the removal": (L: Ledger) => ({
    kind: "install.decommission",
    floats: false,
    fields: { release_sha256: "a".repeat(64), reason: "retire", not_before: iso(L.t), expires: iso(L.t + 10 * DAY) },
  }),
} satisfies Record<
  string,
  (L: Ledger, spare: string) => { kind: string; floats: boolean; fields: Record<string, Json> }
>;

const HISTORIES = {
  "on day 399, with every record still there": () => estate(399, (log, start) => log.daily(start, 399)),
  "on day 401, when AWS has deleted the first records and their streams": () =>
    estate(401, (log, start) => log.daily(start, 401)),
  "on day 401, when the streams of the first records are left empty": () =>
    estate(401, (log, start) => log.daily(start, 401), { expired: "stream stays" }),
  "after 201 full scans without a complete one": () =>
    estate(200, (log, start) => log.daily(start, 200, { state: "PARTIAL" })),
  "when the scan of day 3 made its log stream and could not write into it": () =>
    estate(10, (log, start) => log.daily(start, 10, { missed: 3 })),
  "when one log stream beside the records is empty": () =>
    estate(100, (log, start) => {
      log.daily(start, 100);
      log.empty(start + DAY);
    }),
  "when more empty log streams than the reader lists come before the first record": () =>
    estate(100, (log, start) => {
      log.daily(start, 100);
      for (let i = 0; i < 500; i += 1) log.empty(start - DAY + i);
    }),
  "when a record is cut short": () =>
    estate(10, (log, start) => {
      log.daily(start, 10);
      log.other(start + 2 * DAY, start + 2 * DAY + HOUR, '{"run_id":"');
    }),
  "when a record is larger than a record can be": () =>
    estate(10, (log, start) => {
      log.daily(start, 10);
      log.other(start + 2 * DAY, start + 2 * DAY + HOUR, " ".repeat(256 * 1024 + 1));
    }),
  "when the log cannot be read at all": () =>
    estate(20, (log) => {
      log.client.describeLogStreams = () => Promise.reject(new Error("AccessDenied"));
    }),
};

it("finds the sole complete run after an empty first page with all three readers", async () => {
  const { start, log, deps } = estate(1, (history, at) => {
    history.emptyFirstPage = true;
    history.scan(at + HOUR, GENESIS_CHAIN_HASH);
  });
  const facts = (await deps.store.read()).run_facts;
  expect(facts).toMatchObject({ first_complete_ms: start + HOUR, runs: [{ run_id: log.ids[0] }] });
  expect(await runsReader({ runs: sdkRunLedger(log.sdk, GROUP) }, INSTANCE)?.()).toEqual(facts);
  expect(
    await readBeforeDeadline(20_000, (scope) =>
      readRunFactsJoined((signal) => publicationSdkRuns(log.sdk, GROUP, signal), INSTANCE, scope),
    ),
  ).toEqual(facts);
});

describe.each(Object.entries(HISTORIES))("a signature %s", (_when, history) => {
  it.each(Object.keys(RECORDS) as (keyof typeof RECORDS)[])("%s is accepted", async (kind) => {
    expect(await history().sign(kind)).toMatchObject({ status: 200, outcome: "landed", seq: 1 });
  });

  it("is judged on the same facts by the notary, the scan, the console and the command line", async () => {
    const { log, deps } = history();
    const denied = await log.client.describeLogStreams(GROUP, {}, null).then(
      () => false,
      () => true,
    );
    const read = await deps.store.read();
    expect(read.evidence_gaps).toBeUndefined();
    const notary = read.run_facts ?? null;
    const others = await runsReader({ runs: sdkRunLedger(log.sdk, GROUP) }, INSTANCE)?.();
    const publication = readBeforeDeadline(20_000, (scope) =>
      readRunFactsJoined((signal) => publicationSdkRuns(log.sdk, GROUP, signal), INSTANCE, scope),
    );
    if (denied) {
      expect(notary).toBeNull();
      expect(others).toEqual({ ...NO_RUN_FACTS, unread: true });
      await expect(publication).rejects.toThrow("AccessDenied");
    } else {
      expect(others).toEqual(notary);
      expect(await publication).toEqual(notary);
    }
  });
});

// A landing on an unread history waits its normal time. The line says so, and the caller's answer stays as it was.
describe("the line of a record that landed", () => {
  it.each([
    ["when the log cannot be read at all", true],
    ["on day 401, when AWS has deleted the first records and their streams", false],
    ["on day 399, with every record still there", false],
  ] as const)("%s, says the history went unread: %s", async (when, unread) => {
    const { sign, lines } = HISTORIES[when]();
    const answer = await sign("a new approver");
    expect(Object.keys(answer).sort()).toEqual(["outcome", "record_hash", "seq", "status"]);
    const line = lines().at(-1);
    expect(line).toMatchObject({ level: "info", msg: "authority.record.landed", seq: 1, kind: "keeper.invite" });
    expect(line?.run_facts).toBe(unread ? "unread" : undefined);
    expect(line).not.toHaveProperty("reads");
  });

  it("says nothing of the history where the notary is given no log to read", async () => {
    const { sign, lines } = estate(20, () => undefined, { noLog: true });
    expect(await sign("a new approver")).toMatchObject({ outcome: "landed" });
    expect(lines().at(-1)).not.toHaveProperty("run_facts");
  });
});

// The first week opens on the whole chain or not at all: each of these logs differs from the proven one by one record.
describe("a run history whose chain is broken", () => {
  const nameOf = (log: RunLog, i: number) => `${INSTANCE}/${log.ids[i]}`;
  const recordOf = (log: RunLog, i: number) =>
    JSON.parse(log.streams.get(nameOf(log, i))?.[0]?.message ?? "null") as RunLedgerRecord;
  const BREAKS: Record<string, (log: RunLog, start: number) => void> = {
    "a record is missing": (log) => log.streams.delete(nameOf(log, 1)),
    "a record's stream is empty": (log) => log.streams.set(nameOf(log, 1), []),
    "a record does not match its own hash": (log, start) =>
      log.streams.set(nameOf(log, 1), [
        {
          message: JSON.stringify({ ...recordOf(log, 1), report_hash: "f".repeat(64) }),
          ingestionTime: start + DAY + HOUR,
        },
      ]),
    "two records follow the same one": (log, start) => log.scan(start + 3 * DAY, recordOf(log, 0).chain_hash),
    "a second first record is there": (log, start) => log.scan(start + 3 * DAY, GENESIS_CHAIN_HASH as Sha256Hex),
    "the first record is gone and another stands in for it": (log, start) => {
      log.streams.delete(nameOf(log, 0));
      log.scan(start + 3 * DAY, GENESIS_CHAIN_HASH as Sha256Hex);
    },
    "a record stands behind another event": (log, start) =>
      log.streams.get(nameOf(log, 3))?.unshift({ message: "{}", ingestionTime: start + 3 * DAY + 2 * HOUR }),
  };

  it("opens the first week while the chain is whole", async () => {
    const { deps } = estate(4, (log, start) => log.daily(start, 4), { choice: true });
    const f = await readAndFold(deps);
    if ("unread" in f) throw new Error("the ledger was not read");
    expect(f.state.baseline?.open).toBe(true);
  });

  it.each(Object.entries(BREAKS))("gives no first-week wait, and takes a signature, when %s", async (_when, change) => {
    const broken = () =>
      estate(
        4,
        (log, start) => {
          log.daily(start, 4);
          change(log, start);
        },
        { choice: true },
      );
    const { deps } = broken();
    const f = await readAndFold(deps);
    if ("unread" in f) throw new Error("the ledger was not read");
    expect(f.read.run_facts).toEqual(NO_RUN_FACTS);
    expect(f.state.baseline).toBeUndefined();
    expect(f.state.decisions).toMatchObject([{ seq: 1, lock_s: FLOORS.locks.quiet.solo_lock_s }]);
    for (const kind of Object.keys(RECORDS) as (keyof typeof RECORDS)[])
      expect(await broken().sign(kind), kind).toMatchObject({ status: 200, outcome: "landed", seq: 2 });
  });
});

describe("a choice signed alone in the first week", () => {
  it.each([10, 399, 401, 800])("is judged on day %i as it was before, with the week proven or not", async (day) => {
    const { start, deps } = estate(day, (log, from) => log.daily(from, day), { choice: true });
    const f = await readAndFold(deps);
    // The verifier and the gate fold the same records without any run history.
    const without = { ...deps.store, read: async () => ({ ...(await deps.store.read()), run_facts: null }) };
    const g = await readAndFold({ ...deps, store: without });
    if ("unread" in f || "unread" in g) throw new Error("the ledger was not read");
    expect(f.state.baseline?.from_ms).toBe(day < 400 ? start + HOUR : undefined);
    expect(g.state.baseline).toBeUndefined();
    expect(f.state.decisions).toMatchObject([{ seq: 1, status: "applied", lock_s: 3600 }]);
    expect(stateSha256(f.state)).toBe(stateSha256(g.state));
  });

  // Both waits are one hour, so an applied choice stays applied after the records that prove its week expire. A release
  // that makes them differ must first keep the proof of the week in the signed records.
  it("waits as long as one signed after it", () => {
    expect(FLOORS.caps.baseline.solo_lock_s).toBe(FLOORS.locks.quiet.solo_lock_s);
  });
});
