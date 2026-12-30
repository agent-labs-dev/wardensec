import {
  type CloudWatchLogsClient,
  DescribeLogStreamsCommand,
  GetLogEventsCommand,
} from "@aws-sdk/client-cloudwatch-logs";
import { describe, expect, it } from "vitest";
import {
  FIXTURE_OUTCOME,
  fixtureLedger,
  fixtureObjects,
  trustOutcome,
} from "../authority/__fixtures__/trust-release.js";
import { evidenceOf } from "../authority/evidence.js";
import { checkRunFacts, type RunFacts } from "../authority/kernel/caps.js";
import type { FoldRefusal } from "../authority/kernel/fold.js";
import { setupCommitment } from "../authority/kernel/genesis.js";
import { carriedChoices, GENESIS_CHOICES } from "../authority/kernel/genesiscarry.js";
import { exceptionHashes } from "../authority/kernel/kinds/exceptions.js";
import type { HubVersion } from "../authority/kernel/walk.js";
import { authorityCounts } from "../authority/project.js";
import {
  type AuthorityRead,
  GENESIS_TAG,
  type HubSource,
  type ListedObject,
  type MailboxSource,
  type TagSource,
} from "../authority/read.js";
import { NO_RUN_FACTS } from "../authority/run-facts.js";
import { FoldClock } from "../authority/time.js";
import type { HubSession } from "../aws/identity.js";
import { AuthorityBlock, LicenseBlock, type RunLedgerRecord } from "../model/ledger.js";
import { GENESIS_CHAIN_HASH } from "../model/manifest.js";
import type { RunId, Sha256Hex } from "../model/primitives.js";
import { baseInput } from "../rules/__fixtures__/estate.js";
import { parseRuleCtxInput } from "../rules/ctx.js";
import { ledgerFor } from "../state/__fixtures__/fakes.js";
import type { StateStore } from "../state/index.js";
import { ACCOUNT, BUCKET, DAY, INSTANCE, keeperId, Ledger, newKey, SETUP_CODE } from "../testing/authority-ledger.js";
import {
  type AuthoritySources,
  authorityBlock,
  authorityBucket,
  authorityPhase,
  authoritySignals,
  licenseBlock,
  runsReader,
  sdkRunLedger,
  seenFrom,
  settleRunHistory,
} from "./authority.js";
import { type StepContext, ulid } from "./lifecycle.js";

// The scanner's authority fold inside the scope step: it reads, folds, keeps a clean fold as its own last known good,
// holds that while degraded, projects, and logs one closed line. It never throws for anything AWS does, and a read that
// runs out of time is unread.

const K1 = keeperId(1);

function fakeStore() {
  const objects = new Map<string, Uint8Array>();
  const store = {
    scope: { instance_id: INSTANCE, profile: "full" },
    objects,
    async getBytes(key: string) {
      await Promise.resolve();
      return objects.get(key) ?? null;
    },
    async putBytes(key: string, bytes: Uint8Array) {
      await Promise.resolve();
      objects.set(key, bytes);
    },
  };
  return store;
}

function ctxFor(lines: { event: string; fields: unknown }[]): StepContext {
  return {
    run: { config: { config: { instance_id: INSTANCE, authority: { generation: 1 } } } },
    log: { info: (event: string, fields: unknown) => lines.push({ event, fields }) },
  } as unknown as StepContext;
}

const hubSession = { kind: "hub", account: ACCOUNT } as unknown as HubSession;

function sourcesFor(
  versions: () => readonly HubVersion[] | "fail" | "hang",
  o: { mailbox?: "empty" | "fail" } = {},
): (s: AbortSignal) => AuthoritySources {
  return (signal) => {
    const hub: HubSource = {
      listVersions: async () => {
        const v = versions();
        if (v === "fail") throw new Error("AccessDenied");
        if (v === "hang") {
          await new Promise((_, reject) => signal.addEventListener("abort", () => reject(new Error("aborted"))));
        }
        const list = v as readonly HubVersion[];
        return {
          objects: list.map(
            (x): ListedObject => ({
              key: x.key,
              version_id: x.version_id,
              lm: x.lm,
              size: x.size,
              etag: x.etag,
              storage_class: x.storage_class,
              delete_marker: x.delete_marker,
            }),
          ),
          next: null,
        };
      },
      getObject: async (key, version_id) => {
        await Promise.resolve();
        const v = (versions() as readonly HubVersion[]).find((x) => x.key === key && x.version_id === version_id);
        if (v?.bytes == null) throw new Error("x");
        return { bytes: v.bytes };
      },
    };
    const tags: TagSource = { roleTags: async () => ({ [GENESIS_TAG]: setupCommitment(SETUP_CODE) as string }) };
    const mailbox: MailboxSource | null =
      o.mailbox === undefined
        ? null
        : {
            list: async () => {
              await Promise.resolve();
              if (o.mailbox === "fail") throw new Error("AccessDenied");
              return { objects: [], next: null };
            },
            getObject: () => Promise.reject(new Error("x")),
          };
    return { hub, mailbox, tags, checkpoint: null };
  };
}

describe("authorityPhase", () => {
  it("names the bucket the way the hub template does", () => {
    expect(authorityBucket(ACCOUNT, INSTANCE, 1)).toBe(BUCKET);
    expect(authorityBucket(ACCOUNT, INSTANCE, 12)).toBe(`wardensec-authority-${ACCOUNT}-${INSTANCE}-g12`);
  });

  it("folds a clean ledger, keeps it as its last known good once, and logs one closed line", async () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const store = fakeStore();
    const lines: { event: string; fields: unknown }[] = [];
    const clock = () => new FoldClock({ wall: () => L.t, mono: () => 0 });
    const run = await authorityPhase({
      ctx: ctxFor(lines),
      hub: hubSession,
      store: store as unknown as StateStore,
      sources: sourcesFor(() => L.hub),
      seen: null,
      clock: clock(),
    });
    expect(run.state.degraded).toBeNull();
    expect(run.lkg).toBe("kept");
    expect(run.counts.keepers).toBe(1);
    expect(run.policy.source).toBe("ledger");
    expect(store.objects.size).toBe(1);
    expect([...store.objects.keys()][0]).toMatch(/\/authority-lkg\/current\.json$/);
    expect(lines).toEqual([
      {
        event: "authority.fold",
        fields: expect.objectContaining({ status: "folded", degraded: null, head_seq: 0, lkg: "kept", unread: 0 }),
      },
    ]);
    const again = await authorityPhase({
      ctx: ctxFor(lines),
      hub: hubSession,
      store: store as unknown as StateStore,
      sources: sourcesFor(() => L.hub),
      seen: null,
      clock: clock(),
    });
    expect(again.lkg).toBe("unchanged");
  });

  it("an unreadable bucket is degraded: detection on defaults, Defend and the license on the last known good", async () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const store = fakeStore();
    const base = { ctx: ctxFor([]), hub: hubSession, store: store as unknown as StateStore, seen: null };
    await authorityPhase({
      ...base,
      sources: sourcesFor(() => L.hub),
      clock: new FoldClock({ wall: () => L.t, mono: () => 0 }),
    });
    L.wait(DAY);
    const run = await authorityPhase({
      ...base,
      sources: sourcesFor(() => "fail"),
      clock: new FoldClock({ wall: () => L.t, mono: () => 0 }),
    });
    expect(run.state.degraded).toBe("unread");
    expect(run.policy).toMatchObject({ source: "defaults", degraded: "unread" });
    expect(run.lkg).toBe("held");
    expect(run.held.degraded).toBeNull();
    expect(run.held.roster.keepers).toHaveLength(1);
    expect(run.report.unread).toEqual(["hub"]);
  });

  it("a read that outlives its deadline is unread, not a hang", async () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const run = await authorityPhase({
      ctx: ctxFor([]),
      hub: hubSession,
      store: fakeStore() as unknown as StateStore,
      sources: sourcesFor(() => "hang"),
      seen: null,
      clock: new FoldClock({ wall: () => L.t, mono: () => 0 }),
      deadlineMs: 20,
    });
    expect(run.state.degraded).toBe("unread");
    expect(run.lkg).toBe("none");
  });

  it("a corrupted or foreign stored last known good is ignored, never trusted", async () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const store = fakeStore();
    store.objects.set(`wardensec/${INSTANCE}/authority-lkg/current.json`, new TextEncoder().encode('{"v":1}'));
    const run = await authorityPhase({
      ctx: ctxFor([]),
      hub: hubSession,
      store: store as unknown as StateStore,
      sources: sourcesFor(() => "fail"),
      seen: null,
      clock: new FoldClock({ wall: () => L.t, mono: () => 0 }),
    });
    expect(run.lkg).toBe("none");
    expect(run.held).toBe(run.state);
  });
});

// The fold's self codes, and the run record's blocks.
describe("authoritySignals, authorityBlock, licenseBlock, seenFrom", () => {
  const ctx = () => ctxFor([]);
  const clockAt = (L: Ledger) => new FoldClock({ wall: () => L.t, mono: () => 0 });

  it("a degraded fold raises its critical code, sets alarm, and the blocks parse", async () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const run = await authorityPhase({
      ctx: ctx(),
      hub: hubSession,
      store: fakeStore() as unknown as StateStore,
      sources: sourcesFor(() => "fail"),
      seen: null,
      clock: clockAt(L),
    });
    expect(run.signals).toEqual([{ code: "AUTHORITY_UNREAD", account: ACCOUNT, subject: "ledger" }]);
    expect(run.alarm).toBe(true);
    const block = authorityBlock(run, 1);
    expect(AuthorityBlock.parse(block)).toEqual(block);
    expect(block).toMatchObject({ degraded: "unread", alarm: true, head_seq: null, lkg: "none" });
    expect(LicenseBlock.parse(licenseBlock(run))).toEqual({ state: "unlicensed" });
  });

  it("strays and extra versions are named by a digest, never by the key an attacker chose", async () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const expires = new Date(L.t + 6 * DAY).toISOString().replace(/\.\d{3}Z$/, "Z");
    L.put(
      "keeper.invite",
      K1,
      { person: { keeper_id: keeperId(2), email_hmac: "b".repeat(64), display: "CD" }, expires },
      { key: a },
    );
    const base = L.hub[1] as HubVersion;
    const hub = [
      ...L.hub,
      { ...base, key: "evil<script>.txt", version_id: "s1" },
      { ...base, version_id: "v2", lm: base.lm + 1000 },
    ];
    const run = await authorityPhase({
      ctx: ctx(),
      hub: hubSession,
      store: fakeStore() as unknown as StateStore,
      sources: sourcesFor(() => hub),
      seen: null,
      clock: clockAt(L),
    });
    const codes = run.signals.map((s) => s.code).sort();
    // One keeper signed the invite, so it also waits a solo lock.
    expect(codes).toEqual([
      "AUTHORITY_PENDING_LOCKED",
      "AUTHORITY_SOLO_PENDING",
      "AUTHORITY_STRAY",
      "AUTHORITY_TAMPERED",
    ]);
    expect(run.signals.find((s) => s.code === "AUTHORITY_PENDING_LOCKED")).toMatchObject({
      subject: "r1",
      facts: { class: "root" },
    });
    expect(run.signals.find((s) => s.code === "AUTHORITY_SOLO_PENDING")?.subject).toBe("r1");
    for (const s of run.signals.filter((x) => !/^AUTHORITY_(PENDING_LOCKED|SOLO_PENDING)$/.test(x.code))) {
      expect(s.subject).toMatch(/^(stray|version)-[0-9a-f]{16}$/);
      expect(JSON.stringify(s)).not.toContain("evil");
    }
    expect(run.alarm).toBe(true);
    expect(run.lkg).toBe("none");
  });

  it("a clean fold raises nothing and sets no alarm; a refusal is new once, then not", async () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const clean = await authorityPhase({
      ctx: ctx(),
      hub: hubSession,
      store: fakeStore() as unknown as StateStore,
      sources: sourcesFor(() => L.hub),
      seen: null,
      clock: clockAt(L),
    });
    expect(clean.signals.map((x) => x.code)).toEqual([]);
    expect(clean.alarm).toBe(false);
    const refused = L.put(
      "quorum.set",
      K1,
      { quorums: { quiet: 9, access: 1, root: 1, defend: 1 } },
      { key: a, refused: true },
    );
    const first = await authorityPhase({
      ctx: ctx(),
      hub: hubSession,
      store: fakeStore() as unknown as StateStore,
      sources: sourcesFor(() => L.hub),
      seen: null,
      clock: clockAt(L),
    });
    expect(first.signals).toEqual([
      expect.objectContaining({
        code: "AUTHORITY_REFUSED",
        subject: `r${refused.seq}`,
        facts: { reason: expect.any(String) },
      }),
    ]);
    expect(first.alarm).toBe(false);
    // review: `at_ms` is what the fold recorded, never the record's `finished`. This fold had no mailbox to see, so it
    // saw through nothing and the next run counts every mailbox record as new.
    const record = { finished: new Date(L.t).toISOString(), authority: authorityBlock(first, 1) };
    const seen = seenFrom(record as unknown as RunLedgerRecord);
    expect(seen).toEqual({ head_seq: first.state.head?.seq ?? null, at_ms: null });
    expect(seenFrom(null)).toBeNull();
  });

  it("raises a mailbox refusal dropped between the previous fold and that run's finish", async () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const foldAt = L.t;
    const previous = await authorityPhase({
      ctx: ctx(),
      hub: hubSession,
      store: fakeStore() as unknown as StateStore,
      sources: sourcesFor(() => L.hub, { mailbox: "empty" }),
      seen: null,
      clock: clockAt(L),
    });
    const block = authorityBlock(previous, 1);
    expect(AuthorityBlock.safeParse(block).success).toBe(true);
    // The block says when the fold saw the mailbox through: no later than the fold itself, whole seconds.
    expect(block.seen_through).not.toBeNull();
    expect(Date.parse(block.seen_through as string)).toBeLessThanOrEqual(foldAt);
    // The run persisted ten minutes after its scope-step fold; a forged record landed five minutes after the fold.
    const record = { finished: new Date(foldAt + 10 * 60_000).toISOString(), authority: block };
    const seen = seenFrom(record as unknown as RunLedgerRecord);
    const forged = {
      source: "mailbox" as const,
      seq: null,
      lm: foldAt + 5 * 60_000,
      body_sha256: "f".repeat(64),
      kind: null,
      reason: "replay" as FoldRefusal,
    };
    const state = { ...previous.state, refused: [forged] };
    const signals = authoritySignals(state, previous.report, false, seen, ACCOUNT as never, false);
    expect(signals).toEqual([expect.objectContaining({ code: "AUTHORITY_REFUSED", subject: `m-${"f".repeat(16)}` })]);
    expect(authorityCounts(state, { early: foldAt + 20 * 60_000, late: foldAt + 20 * 60_000 }, seen).refused_new).toBe(
      1,
    );
    // A record the fold did see (landed before it listed) is not new again.
    const old = { ...state, refused: [{ ...forged, lm: foldAt - 60_000 }] };
    expect(authoritySignals(old, previous.report, false, seen, ACCOUNT as never, false)).toEqual([]);

    // A fold that could not read the mailbox does not move the instant forward: it carries the previous one.
    L.t += 60 * 60_000;
    const blind = await authorityPhase({
      ctx: ctx(),
      hub: hubSession,
      store: fakeStore() as unknown as StateStore,
      sources: sourcesFor(() => L.hub, { mailbox: "fail" }),
      seen,
      clock: clockAt(L),
    });
    expect(blind.report.unread).toContain("mailbox");
    expect(blind.seen_through_ms).toBe(seen?.at_ms);
  });

  // the first run that sees position 0 after a run that recorded none names every carried choice, once.
  it("raises AUTHORITY_GENESIS once, naming the carried choices", async () => {
    const L = new Ledger();
    L.genesis([newKey(K1)], undefined, {
      policy: [{ key: "scope.accounts", op: "set", value: { mode: "only", accounts: [ACCOUNT] } }],
      defend: {
        classes: ["identity", "contain", "exposure"],
        scope: { accounts: [ACCOUNT], clusters: [] },
        hold: [{ account_id: ACCOUNT, mode: "account" }],
        release_keyset_sha256: "b".repeat(64),
        settings: {},
      },
    });
    const phase = await authorityPhase({
      ctx: ctx(),
      hub: hubSession,
      store: fakeStore() as unknown as StateStore,
      sources: sourcesFor(() => L.hub),
      seen: null,
      clock: clockAt(L),
    });
    const signals = (seen: { head_seq: number | null; at_ms: number | null } | null) =>
      authoritySignals(phase.state, phase.report, false, seen, ACCOUNT as never, false).filter(
        (x) => x.code === "AUTHORITY_GENESIS",
      );
    const first = signals({ head_seq: null, at_ms: null });
    const parsed = parseRuleCtxInput(baseInput({ self: { signals: first } }));
    expect(parsed.data.self.signals).toEqual([
      expect.objectContaining({ subject: "r0", facts: { carried: "policy+defend" } }),
    ]);
    expect(signals({ head_seq: 0, at_ms: null })).toEqual([]);
    expect(signals(null)).toEqual([]);

    // Exhaust the power set of the fold's fixed vocabulary, including combinations its other checks may rule out.
    const values = new Set<string>();
    for (let mask = 0; mask < 2 ** GENESIS_CHOICES.length; mask++) {
      const selected = new Set(GENESIS_CHOICES.filter((_, i) => (mask & (1 << i)) !== 0));
      const choices = carriedChoices({
        witness: selected.has("witness") ? {} : null,
        clusters: selected.has("clusters") ? [{}] : [],
        channels: selected.has("channels") ? [] : null,
        assurance: selected.has("assurance") ? [{}] : [],
        policy: selected.has("policy") ? [{ key: "scope.accounts" }] : [],
        defend: selected.has("defend") ? {} : null,
        egress: selected.has("egress") ? [{}] : [],
        model: selected.has("model") ? {} : null,
        invite: selected.has("invite") ? {} : null,
        carry: selected.has("carry") ? {} : null,
      });
      expect(choices).toEqual([...selected]);
      const state = {
        ...phase.state,
        alarms: phase.state.alarms.map((alarm) =>
          alarm.code === "AUTHORITY_GENESIS" ? { ...alarm, carried: choices } : alarm,
        ),
      };
      const produced = authoritySignals(state, phase.report, false, { head_seq: null, at_ms: null }, ACCOUNT, false);
      const accepted = parseRuleCtxInput(baseInput({ self: { signals: produced } })).data.self.signals;
      const token = [...selected].join("+") || "none";
      expect(accepted).toContainEqual(
        expect.objectContaining({ code: "AUTHORITY_GENESIS", facts: { carried: token } }),
      );
      values.add(token);
    }
    expect(values.size).toBe(2 ** GENESIS_CHOICES.length);
  });
});

// the scanner passes the release trust facts it reads from the release bucket with its own session.
describe("authorityPhase with the release trust facts", () => {
  it("folds the fixture release as every folder does, and logs what it held in closed words", async () => {
    const { L, params } = fixtureLedger();
    const { store, running } = fixtureObjects();
    const lines: { event: string; fields: unknown }[] = [];
    const run = await authorityPhase({
      ctx: ctxFor(lines),
      hub: hubSession,
      store: fakeStore() as unknown as StateStore,
      sources: sourcesFor(() => L.hub),
      seen: null,
      clock: new FoldClock({ wall: () => L.t, mono: () => 0 }),
      release: running,
      releaseObjects: () => store,
    });
    expect(trustOutcome(run.state, params)).toEqual(FIXTURE_OUTCOME);
    expect(lines.find((l) => l.event === "authority.fold")?.fields).toMatchObject({
      trust: { release_txt: "read", params: "read", guards: "read", derived: 1, capped: false, unread: 0 },
    });
    // Without the bucket the same ledger cannot judge the record: params_unknown, never a default.
    const blind = await authorityPhase({
      ctx: ctxFor([]),
      hub: hubSession,
      store: fakeStore() as unknown as StateStore,
      sources: sourcesFor(() => L.hub),
      seen: null,
      clock: new FoldClock({ wall: () => L.t, mono: () => 0 }),
      release: running,
    });
    expect(blind.state.degraded).toBe("unread");
    expect(evidenceOf(blind.state)).toEqual([{ kind: "parameters", key: running.release_sha256 }]);
  });
});

// the scanner reads the run facts from the run ledger beside the authority bucket and folds with them, through the same
// SDK adapter the CLI and the console use; the clean fold is still kept as its last known good.
describe("run facts in the scanner's fold", () => {
  const H = (c: string) => c.repeat(64);
  const CLASS = { rule_id: "V-021", facts: { check: "role_unused", days: 120 }, max_severity: "medium" };
  const HOUR = 3600_000;

  function ledgerLogs(runs: readonly { record: RunLedgerRecord; at: number }[]) {
    const calls: string[] = [];
    const logs = {
      async send(cmd: object) {
        await Promise.resolve();
        if (cmd instanceof DescribeLogStreamsCommand) {
          calls.push(`describe ${cmd.input.logStreamNamePrefix} ${cmd.input.descending}`);
          return { logStreams: runs.map((r) => ({ logStreamName: `${INSTANCE}/${r.record.run_id}` })) };
        }
        if (cmd instanceof GetLogEventsCommand) {
          calls.push(`get ${cmd.input.logStreamName}`);
          const r = runs.find((x) => `${INSTANCE}/${x.record.run_id}` === cmd.input.logStreamName);
          return { events: r === undefined ? [] : [{ message: JSON.stringify(r.record), ingestionTime: r.at }] };
        }
        throw new Error("unexpected call");
      },
    };
    return { logs: logs as unknown as CloudWatchLogsClient, calls };
  }

  it("waits one hour for a solo quiet of an earlier run in the first week, and keeps the fold", async () => {
    const L = new Ledger();
    const k = newKey(K1);
    L.genesis([k]);
    const first = ulid(L.t - DAY - 60_000) as RunId;
    const a = ledgerFor(first, GENESIS_CHAIN_HASH as Sha256Hex, { state: "COMPLETE" });
    const basis = ulid(L.t - HOUR - 60_000) as RunId;
    const b = ledgerFor(basis, a.chain_hash, { state: "COMPLETE" });
    const counts = { ...a.counts, open_critical: 0, by_severity: { info: 0, low: 0, medium: 0, high: 0, critical: 0 } };
    const runs = [
      { record: { ...a, counts }, at: L.t - DAY },
      { record: { ...b, counts }, at: L.t - HOUR },
    ];
    const created = Math.floor((L.t + 50_000) / 1000) * 1000;
    const rec = L.put(
      "accept_class",
      K1,
      {
        class: CLASS,
        reason: "Unused roles in the sandbox",
        expires: new Date(created + 90 * DAY).toISOString().replace(/\.\d{3}Z$/, "Z"),
        effect: {
          class: "quiet",
          ...exceptionHashes(CLASS as never),
          basis: { run_id: basis, report_hash: H("e") },
          quiets: ["a1", "a2", "a3"],
          quiets_total: 3,
          ceiling: 3,
        },
      },
      { key: k },
    );
    const { logs, calls } = ledgerLogs(runs);
    const lines: { event: string; fields: unknown }[] = [];
    const sources = sourcesFor(() => L.hub);
    const run = await authorityPhase({
      ctx: ctxFor(lines),
      hub: hubSession,
      store: fakeStore() as unknown as StateStore,
      sources: (signal) => ({ ...sources(signal), runs: sdkRunLedger(logs, "/wardensec/ledger/x", signal) }),
      seen: null,
      clock: new FoldClock({ wall: () => L.t, mono: () => 0 }),
    });
    expect(calls[0]).toBe(`describe ${INSTANCE}/0 false`);
    expect(run.state.decisions.find((d) => d.body_sha256 === rec.body_sha256)?.lock_s).toBe(3600);
    expect(run.state.baseline?.open).toBe(true);
    expect(run.lkg).toBe("kept");
    expect(lines.at(-1)?.fields).toEqual(expect.objectContaining({ run_facts: "read", baseline_open: true }));

    // Without the run ledger the same record waits its full solo lock (1 hour): the stricter rule holds.
    const without = await authorityPhase({
      ctx: ctxFor([]),
      hub: hubSession,
      store: fakeStore() as unknown as StateStore,
      sources,
      seen: null,
      clock: new FoldClock({ wall: () => L.t, mono: () => 0 }),
    });
    expect(without.state.decisions.find((d) => d.body_sha256 === rec.body_sha256)?.lock_s).toBe(3600);
  });

  // The history only ever shortens a wait, so a scan that finds no first week in it keeps a clean fold and its last
  // known good.
  it.each([
    { when: "the first records are past their retention", run_facts: "read", open: false },
    { when: "one log stream is empty", run_facts: "read", open: true },
    { when: "the log cannot be read", run_facts: "unread", open: false },
  ])("keeps the fold clean when $when", async ({ when, run_facts, open }) => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const a = ledgerFor(ulid(L.t - 2 * DAY) as RunId, GENESIS_CHAIN_HASH as Sha256Hex, { state: "COMPLETE" });
    const b = ledgerFor(ulid(L.t - DAY) as RunId, a.chain_hash, { state: "COMPLETE" });
    const runs = [
      { record: a, at: L.t - 2 * DAY + 60_000 },
      { record: b, at: L.t - DAY + 60_000 },
    ];
    const { logs } = ledgerLogs(when === "the first records are past their retention" ? runs.slice(1) : runs);
    const empty = { logStreamName: `${INSTANCE}/${ulid(L.t - 2 * DAY + HOUR)}` };
    const client = {
      async send(cmd: object) {
        if (when === "the log cannot be read") throw new Error("AccessDenied");
        const out = (await logs.send(cmd as never)) as { logStreams?: object[] };
        return when === "one log stream is empty" && out.logStreams ? { logStreams: [...out.logStreams, empty] } : out;
      },
    } as unknown as CloudWatchLogsClient;
    const lines: { event: string; fields: unknown }[] = [];
    const sources = sourcesFor(() => L.hub);
    const run = await authorityPhase({
      ctx: ctxFor(lines),
      hub: hubSession,
      store: fakeStore() as unknown as StateStore,
      sources: (signal) => ({ ...sources(signal), runs: sdkRunLedger(client, "/wardensec/ledger/x", signal) }),
      seen: null,
      clock: new FoldClock({ wall: () => L.t, mono: () => 0 }),
    });
    expect(evidenceOf(run.state)).toEqual([]);
    expect(run.state.degraded).toBeNull();
    expect(run.lkg).toBe("kept");
    expect(run.report.run_facts).toBe(run_facts);
    // What was not read is absent from the fold's input, and so from an export of it.
    expect(run.input !== undefined && "run_facts" in run.input).toBe(run_facts === "read");
    expect(lines.at(-1)?.fields).toEqual(expect.objectContaining({ run_facts, baseline_open: open }));
  });

  // Whoever hands the read on may copy its facts. An unread history must not become one that was read and proves nothing.
  it.each([
    ["the same object", (f: RunFacts) => f],
    ["a spread copy", (f: RunFacts) => ({ ...f })],
    ["a structured clone", (f: RunFacts) => structuredClone(f)],
    ["a trip through JSON", (f: RunFacts) => JSON.parse(JSON.stringify(f)) as RunFacts],
  ])("tells an unread history from one that proves nothing through %s", async (_how, copy) => {
    const settled = async (send: () => Promise<object>) => {
      const port = sdkRunLedger({ send } as unknown as CloudWatchLogsClient, "/wardensec/ledger/x");
      const facts = await runsReader({ runs: port }, INSTANCE)?.();
      if (facts === undefined) throw new Error("no reader");
      const read = { input: { run_facts: copy(facts) }, report: { run_facts: "read" } } as unknown as AuthorityRead;
      return { facts, ...settleRunHistory(read) };
    };
    const unread = await settled(() => Promise.reject(new Error("AccessDenied")));
    expect(unread.report.run_facts).toBe("unread");
    expect(unread.input).not.toHaveProperty("run_facts");
    // Not settled, it still gives the kernel no facts.
    expect(checkRunFacts(copy(unread.facts))).toBeNull();
    const none = await settled(async () => ({ logStreams: [] }));
    expect(none.report.run_facts).toBe("read");
    expect(none.input.run_facts).toEqual(NO_RUN_FACTS);
    expect(checkRunFacts(copy(none.facts))).toEqual(NO_RUN_FACTS);
  });
});
