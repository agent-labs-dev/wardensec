import { describe, expect, it } from "vitest";
import { caseNoticeSection } from "../console/pages/settings/alerts.js";
import type { CaseIndex } from "../model/case-index.js";
import { GENESIS_CHAIN_HASH, stateKeys } from "../model/manifest.js";
import type { RunId } from "../model/primitives.js";
import { ulid } from "../model/ulid.js";
import {
  BUCKET,
  fakeBucket,
  fakeLogGroup,
  INSTANCE,
  ledgerFor,
  SHA_A,
  SHA_B,
  silentLog,
} from "../state/__fixtures__/fakes.js";
import { Ledger } from "../state/ledger.js";
import { objectsListBytes, sealRun } from "../state/rc.js";
import { type ListedObject, StateStore } from "../state/s3.js";
import { frameMail } from "../witness/courier/mail.js";
import type { MailSendDeps } from "../witness/courier/run.js";
import { dueCaseNotices, sentSetOf } from "./case-notice.js";
import { sweepCaseNotices, writeCaseNoticeIntent } from "./case-outbox.js";
import {
  CASE_NOTICE_RETRY_WAITS_MS,
  CASE_NOTICE_TRY_MAX,
  type CaseNoticeIntent,
  CaseNoticeOutbox,
  caseNoticeReference,
} from "./case-outbox-shapes.js";
import { readCaseNoticeStatus } from "./case-outbox-status.js";

const epoch = Date.parse("2026-09-08T06:00:00.000Z");
const at = (ms: number) => new Date(epoch + ms).toISOString();
const since = at(-90_000);
const detected_at = at(-1000);

function world() {
  let time = epoch;
  const bucket = fakeBucket();
  const group = fakeLogGroup();
  group.ingestClock = () => time;
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  const ledger = new Ledger({
    logs: group.client,
    store,
    instance_id: INSTANCE,
    clock: () => new Date(time),
    log: silentLog,
  });
  const key = stateKeys.caseNoticeOutbox(store.scope);
  const seen: string[] = [];
  const mail: MailSendDeps = {
    frame: (d) => frameMail(d, { install_seal: null }),
    gate: (m) => ({ ok: true, mail: m }),
    publish: (_subject, text) => {
      seen.push(text);
      return Promise.resolve();
    },
  };
  let serial = 0;
  async function stage(
    profile: "full" | "log" = "full",
    patch: Partial<CaseNoticeIntent> = {},
    change: Partial<CaseIndex["cases"][number]> = {},
    run_id = ulid(time - 2000 + ++serial, new Uint8Array(10)),
  ) {
    const observed = patch.detected_at ?? new Date(time - 1000).toISOString();
    const r = ledgerFor(run_id, GENESIS_CHAIN_HASH, { profile, started: at(-110_000), finished: observed });
    const index: CaseIndex = {
      v: 1,
      run_id,
      at: observed,
      cases: [
        {
          case_id: SHA_A,
          case_sha256: SHA_B,
          merged_from: [],
          opened_at: since,
          updated_at: observed,
          seed_fingerprints: [SHA_B],
          status: "active_attack",
          phase: "live",
          severity: "critical",
          ...change,
        },
      ],
    };
    const source = store.withProfile(profile);
    let indexObject: ListedObject | undefined;
    await source.putRunCases(index, (o) => {
      indexObject = o;
    });
    if (indexObject === undefined) throw new Error("fixture did not write the index");
    const intent = await writeCaseNoticeIntent(source, {
      v: 1,
      run_id,
      profile,
      instance_id: INSTANCE,
      report_hash: r.report_hash,
      detected_at: observed,
      index_sha256: indexObject.sha256,
      closed: [],
      candidates: [
        {
          case_id: change.case_id ?? SHA_A,
          case_sha256: SHA_B,
          kind: "under_attack",
          since: observed === detected_at ? since : observed,
          severity: "critical",
          draft: { subject: "Warden: Under attack", lines: ["A case was judged and committed."] },
        },
      ],
      ...patch,
    });
    return {
      run_id,
      profile,
      async commit(includeIntent = true) {
        const listed = objectsListBytes(
          includeIntent ? [indexObject as ListedObject, intent] : [indexObject as ListedObject],
        );
        await source.putObjectsList(run_id, listed);
        expect((await ledger.withProfile(profile).writeRecord(sealRun(r, listed, null))).status).toBe("WRITTEN");
      },
    };
  }
  return {
    bucket,
    key,
    seen,
    stage,
    sweep: (transport: MailSendDeps = mail, owned = true, activeRunMs?: number) =>
      sweepCaseNotices({ store, ledger, now: () => time, mail: transport, owned, activeRunMs }),
    start: (profile: "full" | "log", run_id: RunId) =>
      store
        .withProfile(profile)
        .putRunStart({ v: 1, instance_id: INSTANCE, profile, run_id, started: at(-110_000), trigger: "scheduled" }),
    legacy: (profile: "full" | "log" = "full") => stateKeys.caseNotices(store.withProfile(profile).scope),
    mail,
    advance: (ms: number) => {
      time += ms;
    },
    rows: () => CaseNoticeOutbox.parse(bucket.getJson(key)).rows,
    status: () => readCaseNoticeStatus(store.scope, (k, max) => store.getBytes(k, max)),
  };
}

describe("case transition notice recovery", () => {
  it("never sends a staged or partially sealed transition, then recovers a committed intent after a crash", async () => {
    const w = world();
    const orphan = await w.stage();
    await w.sweep();
    expect(w.seen).toEqual([]);
    expect(w.rows()).toEqual([]);
    await orphan.commit(false);
    await w.sweep();
    expect(w.seen).toEqual([]);
    const committed = await w.stage();
    await committed.commit();
    // There was no sender in the committing process. A later sweep discovers the sealed run by itself.
    await w.sweep();
    await w.sweep();
    expect(w.seen).toHaveLength(1);
    const [row] = w.rows();
    expect(row).toMatchObject({
      state: "provider_accepted",
      since,
      detected_at,
      committed_at: at(0),
      attempt_at: at(0),
      acknowledged_at: at(0),
    });
    expect(w.seen[0]).toContain(`Notice ID: ${caseNoticeReference(row?.id ?? "")}`);
  });

  it("recovers a pending notice when transport was unavailable before claiming it, keeping its ID", async () => {
    const w = world();
    await (await w.stage()).commit();
    await w.sweep({ ...w.mail, publish: null });
    const [pending] = w.rows();
    expect(pending?.state).toBe("pending");
    expect(w.seen).toEqual([]);
    await expect(
      w.sweep({
        ...w.mail,
        gate: () => {
          throw new Error("worker stopped before reservation");
        },
      }),
    ).rejects.toThrow();
    expect(w.rows()[0]).toMatchObject({ id: pending?.id, state: "pending" });
    await w.sweep();
    expect(w.rows()[0]).toMatchObject({ id: pending?.id, state: "provider_accepted" });
    expect(w.seen).toHaveLength(1);
  });

  it("rechecks a queued notice's sealed proof after the run object ledger becomes unreadable", async () => {
    const w = world();
    const run = await w.stage("log");
    await run.commit();
    await w.sweep({ ...w.mail, publish: null });
    const id = w.rows()[0]?.id;
    const key = stateKeys.objects({ instance_id: INSTANCE, profile: "log" }, run.run_id);
    w.bucket.failGet = (k) => (k === key ? new Error("seal read failed") : null);
    await w.sweep();
    expect(w.rows()[0]).toMatchObject({ id, state: "pending" });
    expect(w.seen).toEqual([]);
    w.bucket.failGet = () => null;
    await w.sweep();
    expect(w.rows()[0]).toMatchObject({ id, state: "provider_accepted" });
    expect(w.seen).toHaveLength(1);
  });

  it("tries a failed send again after a wait, records every try, and stops at the limit as failed", async () => {
    const w = world();
    await (await w.stage()).commit();
    let refuse = true;
    const flaky: MailSendDeps = {
      ...w.mail,
      publish: (_subject, text) => {
        w.seen.push(text);
        return refuse ? Promise.reject(new Error("throttled")) : Promise.resolve();
      },
    };
    await w.sweep(flaky);
    expect(w.seen).toHaveLength(1);
    expect(w.rows()[0]).toMatchObject({
      state: "pending",
      tries: [{ at: at(0), outcome: "send_failed" }],
      retry_after: at(CASE_NOTICE_RETRY_WAITS_MS[0] ?? 0),
    });
    expect(w.rows()[0]?.attempt_at).toBeUndefined();
    const waiting = caseNoticeSection(await w.status());
    expect(waiting).toContain("1 of 8 tries failed, next try after");
    expect(waiting).not.toContain("Accepted by");
    // Before the wait is over nothing is tried; after it, the next run tries again.
    await w.sweep(flaky);
    expect(w.seen).toHaveLength(1);
    w.advance(CASE_NOTICE_RETRY_WAITS_MS[0] ?? 0);
    refuse = false;
    await w.sweep(flaky);
    expect(w.seen).toHaveLength(2);
    expect(w.seen[1]).toBe(w.seen[0]);
    expect(w.rows()[0]).toMatchObject({
      state: "provider_accepted",
      tries: [{ outcome: "send_failed" }, { outcome: "provider_accepted" }],
    });
    expect(w.rows()[0]?.retry_after).toBeUndefined();
    expect(caseNoticeSection(await w.status())).toContain("Accepted by the mail service");

    const v = world();
    await (await v.stage()).commit();
    const down: MailSendDeps = { ...v.mail, publish: () => Promise.reject(new Error("connection refused")) };
    for (const wait of [0, ...CASE_NOTICE_RETRY_WAITS_MS]) {
      v.advance(wait);
      await v.sweep(down);
    }
    expect(v.rows()[0]).toMatchObject({ state: "failed" });
    expect(v.rows()[0]?.tries).toHaveLength(CASE_NOTICE_TRY_MAX);
    v.advance(86_400_000);
    await v.sweep();
    expect(v.seen).toEqual([]);
    expect(await v.status()).toMatchObject({ failed: 1, pending: 0, accepted: 0 });
    const html = caseNoticeSection(await v.status());
    expect(html).toContain("Warden recorded no provider acceptance for 1 alert after 8 tries.");
    expect(html).toContain("Failed: no acceptance recorded after 8 tries");
    expect(html).toContain(
      "Accepted means the mail service or Slack took the alert. For email, ask the recipient to check their inbox.",
    );
  });

  it("tries again a send whose outcome was never written, keeping its Notice ID", async () => {
    const w = world();
    await (await w.stage()).commit();
    await expect(
      w.sweep({
        ...w.mail,
        publish: (_subject, text) => {
          w.seen.push(text);
          w.bucket.failPut = (key) => (key === w.key ? new Error("writer lost after acknowledgement") : null);
          return Promise.resolve();
        },
      }),
    ).rejects.toThrow();
    const [attempt] = w.rows();
    expect(attempt?.state).toBe("attempting");
    w.bucket.failPut = () => null;
    expect(await w.status()).toMatchObject({ pending: 1, retrying: 1, accepted: 0 });
    w.advance(6 * 60_000);
    await w.sweep();
    w.advance(CASE_NOTICE_RETRY_WAITS_MS[0] ?? 0);
    await w.sweep();
    expect(w.seen).toHaveLength(2);
    expect(w.seen[1]).toBe(w.seen[0]);
    expect(w.seen[1]).toContain("A case was judged and committed.");
    expect(w.seen[1]).toContain(`Notice ID: ${caseNoticeReference(attempt?.id ?? "")}`);
    expect(w.rows()[0]).toMatchObject({
      id: attempt?.id,
      state: "provider_accepted",
      tries: [{ outcome: "no_reply" }, { outcome: "provider_accepted" }],
    });
  });

  it("racing full and log sweeps reserve one logical notice from two sealed observations", async () => {
    const w = world();
    const full = await w.stage();
    const log = await w.stage("log", {
      candidates: [
        {
          case_id: SHA_A,
          case_sha256: SHA_B,
          kind: "under_attack",
          since: at(-120_000),
          severity: "critical",
          draft: { subject: "Warden: Under attack", lines: ["Second observation with a different onset."] },
        },
      ],
    });
    await full.commit();
    await log.commit();
    await Promise.all([w.sweep(), w.sweep()]);
    expect(w.seen).toHaveLength(1);
    expect(w.rows()).toHaveLength(1);
  });

  it("holds an unread legacy or shared journal without treating it as a new install", async () => {
    const w = world();
    await (await w.stage()).commit();
    const old = stateKeys.caseNotices({ instance_id: INSTANCE, profile: "log" });
    w.bucket.putJson(old, { bad: true });
    await expect(w.sweep()).rejects.toThrow(/unreadable/);
    expect(w.seen).toEqual([]);
    expect(await w.status()).toBe("unread");
    w.bucket.putJson(old, { v: 1, sent: [{ key: `${SHA_A}|under_attack|${since}`, since }] });
    await w.sweep();
    expect(w.rows()).toEqual([]);
    expect(w.seen).toEqual([]);
    w.bucket.putJson(w.key, { v: 1, rows: "unreadable" });
    await expect(w.sweep()).rejects.toThrow();
    expect(w.seen).toEqual([]);
  });
  it("persists listed refs before advancing pages and rotates past eight unread commit proofs", async () => {
    const w = world();
    w.bucket.pageSize = 4;
    for (let i = 0; i < 8; i++) await w.stage("full", {}, { case_id: i.toString(16).repeat(64) });
    const bad = await w.stage("full", {}, { case_id: "8".repeat(64) });
    const good = await w.stage("full", {}, { case_id: SHA_A });
    await good.commit();
    w.bucket.failGet = (key) =>
      key === stateKeys.caseNoticeIntent(INSTANCE, bad.run_id) ? new Error("intent unread") : null;
    await w.sweep();
    await w.sweep();
    expect(w.seen).toEqual([]);
    await w.sweep();
    expect(w.rows()).toMatchObject([{ source_run_id: good.run_id, state: "provider_accepted" }]);
    expect(await w.status()).toMatchObject({ waitingForCommit: 9 });
  });

  it("rotates past eleven queued rows with unread seals and preserves their status", async () => {
    const w = world();
    const sources = [];
    for (let i = 0; i < 12; i++) {
      const run = await w.stage("full", {}, { case_id: i.toString(16).repeat(64) });
      await run.commit();
      sources.push(run);
    }
    const disabled = { ...w.mail, publish: null };
    await w.sweep(disabled);
    await w.sweep(disabled);
    expect(w.rows()).toHaveLength(12);
    const unread = new Set(sources.slice(0, 11).map((r) => stateKeys.objects(INSTANCE, r.run_id)));
    w.bucket.failGet = (key) => (unread.has(key) ? new Error("seal unread") : null);
    await w.sweep();
    expect(w.seen).toHaveLength(0);
    await w.sweep();
    expect(w.rows().filter((r) => r.state === "provider_accepted")).toMatchObject([
      { source_run_id: sources[11]?.run_id },
    ]);
    expect(await w.status()).toMatchObject({ unreadProof: 11, accepted: 1, failed: 0 });
  });

  it("holds a reopen behind a delayed close while allowing a disjoint case to dispatch", async () => {
    const w = world();
    await (await w.stage()).commit();
    await w.sweep();
    w.advance(10_000);
    const closedAt = at(9_000);
    const close = await w.stage(
      "log",
      { closed: [{ case_id: SHA_A, at: closedAt }], candidates: [] },
      { status: "closed" },
    );
    w.advance(10_000);
    const reopen = await w.stage("full", {
      candidates: [
        {
          case_id: SHA_A,
          case_sha256: SHA_B,
          kind: "under_attack",
          since,
          severity: "critical",
          draft: { subject: "Warden: Under attack", lines: ["Reopened with backdated onset."] },
        },
      ],
    });
    await reopen.commit();
    const independent = await w.stage("log", {}, { case_id: SHA_B });
    await independent.commit();
    await w.sweep();
    expect(w.rows().map((r) => r.source_run_id)).toEqual([expect.any(String), independent.run_id]);
    expect(w.seen).toHaveLength(2);
    await close.commit(); // Log visibility is later than the reopen's ledger ingest time.
    await w.sweep();
    expect(w.rows().find((r) => r.source_run_id === reopen.run_id)?.state).toBe("provider_accepted");
    expect(w.seen).toHaveLength(3);
  });

  it("keeps a verified legacy close past retention and shadows reopen for rollback", async () => {
    const w = world();
    const row = { key: `${SHA_A}|under_attack|${since}`, since };
    w.bucket.putJson(w.legacy("log"), { v: 1, sent: [row] });
    await (await w.stage()).commit();
    await w.sweep();
    expect(w.seen).toHaveLength(0);
    w.advance(10_000);
    await (
      await w.stage("full", { closed: [{ case_id: SHA_A, at: at(9000) }], candidates: [] }, { status: "closed" })
    ).commit();
    await w.sweep();
    expect(sentSetOf(w.bucket.getJson(w.legacy()))?.has(`${SHA_A}|closed|${since}`)).toBe(true);
    // Simulate eviction of the predecessor-compatible projection, leaving its old page in the other scope.
    w.bucket.putJson(w.legacy(), { v: 1, sent: [] });
    w.advance(31 * 86_400_000);
    await (await w.stage("log")).commit();
    await w.sweep();
    expect(w.seen).toHaveLength(1);
    const history = new Set([
      ...(sentSetOf(w.bucket.getJson(w.legacy("log"))) ?? []),
      ...(sentSetOf(w.bucket.getJson(w.legacy()) ?? []) ?? []),
    ]);
    const [notice] = w.rows();
    expect(notice).toBeDefined();
    if (notice === undefined) throw new Error("missing reopened notice");
    const predecessor = { ...notice, since: at(32 * 86_400_000), at: notice.detected_at, dark: [] };
    expect(dueCaseNotices([predecessor], history).due).toEqual([]);
  });

  it("holds on unproved writer ownership and honors a predecessor page on subsequent cutover", async () => {
    const w = world();
    await (await w.stage()).commit();
    await w.sweep(w.mail, false);
    expect(w.seen).toEqual([]);
    expect(caseNoticeSection(await w.status())).toContain("cannot send them at the same time");
    await w.sweep({ ...w.mail, publish: null });
    expect(w.rows()).toMatchObject([{ state: "pending" }]);
    w.bucket.putJson(w.legacy("log"), { v: 1, sent: [{ key: `${SHA_A}|under_attack|${since}`, since }] });
    await w.sweep();
    expect(w.rows()).toMatchObject([{ state: "withheld", withheld_reason: "legacy" }]);
    expect(w.seen).toEqual([]);
  });
  it("does not cross an older admitted run whose case intent has not yet been staged", async () => {
    const w = world();
    const older = ulid(epoch - 4000, new Uint8Array(10));
    await w.start("log", older);
    const newer = await w.stage();
    await newer.commit();
    await w.sweep(w.mail, true, 3_600_000);
    expect(w.rows()).toEqual([]);
    const source = await w.stage("log", {}, {}, older);
    await source.commit();
    await w.sweep(w.mail, true, 3_600_000);
    expect(w.rows()).toMatchObject([{ source_run_id: older, state: "provider_accepted" }]);
  });
});
