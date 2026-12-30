import { describe, expect, it, vi } from "vitest";
import { casePublications } from "../console/model/alert-delivery.js";
import { caseNoticeSection } from "../console/pages/settings/alerts.js";
import { framedSubject } from "../defend/words.js";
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
import { type MailSendDeps, sendWebhooks } from "../witness/courier/run.js";
import { type CourierSigner, newDeliveryId, stagedCourierSigner } from "../witness/courier/webhook.js";
import { CaseNoticeLedger, dueCaseNotices, sentSetOf } from "./case-notice.js";
import { caseNoticeSignals } from "./case-notice-signals.js";
import {
  CaseNoticeWriterUnproved,
  caseNoticeIntentOf,
  sweepCaseNotices,
  writeCaseNoticeIntent,
} from "./case-outbox.js";
import { boundScopes, OUTBOX_MARK, outboxBytes } from "./case-outbox-room.js";
import {
  CASE_NOTICE_RETRY_WAITS_MS,
  CASE_NOTICE_TRY_MAX,
  CASE_OUTBOX_MAX_BYTES,
  type CaseNoticeIntent,
  CaseNoticeOutbox,
  caseNoticeReference,
} from "./case-outbox-shapes.js";
import { readCaseNoticeStatus } from "./case-outbox-status.js";
import { gateMail } from "./deliver.js";
import { SLACK_NOTICE_BUDGET_MS, slackWebhookFingerprint } from "./slack-webhook.js";

const epoch = Date.parse("2026-09-08T06:00:00.000Z");
const at = (ms: number) => new Date(epoch + ms).toISOString();
const since = at(-90_000);
const detected_at = at(-1000);

type SweepInput = Parameters<typeof sweepCaseNotices>[0];

const HOOK = "https://hooks.slack.com/services/T0ABC123/B0ABC123/abcdefghijklmnopqrstuvwx";
const HOOK_2 = "https://hooks.slack.com/services/T0ABC123/B0ABC123/zyxwvutsrqponmlkjihgfedc";

// Signed and staged Slack channels whose posts land in `posts`. `resolve` and `onPost` stand in for the network.
function slackTo(
  posts: string[],
  o: {
    urls?: string[];
    resolve?: () => Promise<{ address: string; family: 4 }[]>;
    onPost?: (url: string, timeoutMs: number) => void | Promise<void>;
  } = {},
): NonNullable<SweepInput["slack"]> {
  const channels = (o.urls ?? [HOOK]).map((url, i) => ({ channel_id: `C-0000000${i}`, url }));
  return {
    signed: channels.map(({ channel_id, url }) => ({ channel_id, fp: slackWebhookFingerprint(url) })),
    staged: channels,
    budgetMs: SLACK_NOTICE_BUDGET_MS,
    deps: {
      gate: { packs: ["core"], canaries: [] },
      release: "0.0.0",
      sleep: () => Promise.resolve(),
      resolve: o.resolve ?? (() => Promise.resolve([{ address: "3.3.3.3", family: 4 as const }])),
      transport: async ({ url, body, timeoutMs }) => {
        await o.onPost?.(url.href, timeoutMs);
        posts.push(body);
        return { status: 200 };
      },
    },
  };
}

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
    ids: readonly string[] = [change.case_id ?? SHA_A],
    indexed?: string,
  ) {
    const observed = patch.detected_at ?? new Date(time - 1000).toISOString();
    const r = ledgerFor(run_id, GENESIS_CHAIN_HASH, { profile, started: at(-110_000), finished: observed });
    const index: CaseIndex = {
      v: 1,
      run_id,
      at: indexed ?? observed,
      cases: ids.map((case_id) => ({
        case_sha256: SHA_B,
        merged_from: [],
        opened_at: since,
        updated_at: observed,
        seed_fingerprints: [SHA_B],
        status: "active_attack",
        phase: "live",
        severity: "critical",
        ...change,
        case_id,
      })),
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
      candidates: ids.map((case_id) => ({
        case_id,
        case_sha256: SHA_B,
        kind: "under_attack",
        since: observed === detected_at ? since : observed,
        severity: "critical",
        draft: { subject: "Warden: Under attack", lines: ["A case was judged and committed."] },
      })),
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
    sweep: (transport: MailSendDeps = mail, owned = true, activeRunMs?: number, more: Partial<SweepInput> = {}) =>
      sweepCaseNotices({ store, ledger, now: () => time, mail: transport, owned, activeRunMs, ...more }),
    start: (profile: "full" | "log", run_id: RunId) =>
      store
        .withProfile(profile)
        .putRunStart({ v: 1, instance_id: INSTANCE, profile, run_id, started: at(-110_000), trigger: "scheduled" }),
    fill: (o: Partial<CaseNoticeOutbox>) =>
      bucket.putJson(
        key,
        CaseNoticeOutbox.parse({ v: 1, rows: [], checked: [], closed: [], discovery: "complete", cursors: {}, ...o }),
      ),
    outbox: () => CaseNoticeOutbox.parse(bucket.getJson(key)),
    legacy: (profile: "full" | "log" = "full") => stateKeys.caseNotices(store.withProfile(profile).scope),
    mail,
    advance: (ms: number) => {
      time += ms;
    },
    rows: () => CaseNoticeOutbox.parse(bucket.getJson(key)).rows,
    status: () => readCaseNoticeStatus(store.scope, (k, max) => store.getBytesWithEtag(k, max, false)),
  };
}

const DAY_MS = 86_400_000;
const idOf = (i: number) => i.toString(16).padStart(64, "0");
const upTo = <T>(n: number, one: (i: number) => T) => Array.from({ length: n }, (_, i) => one(i));
const page = (id: string, from: string) => ({ key: `${id}|under_attack|${from}`, since: from });
const close = (id: string, from: string) => ({ key: `${id}|closed|${from}`, since: from });

const TRIPPED = "see https://example.invalid/now";
const refusedCase = (w: ReturnType<typeof world>) =>
  w.stage("full", {
    candidates: [
      {
        case_id: SHA_A,
        case_sha256: SHA_B,
        kind: "under_attack",
        since,
        severity: "critical",
        draft: { subject: "Under attack: case k-aaaaaaaa (account ending 7777)", lines: [TRIPPED] },
      },
    ],
  });
const realGate: MailSendDeps["gate"] = (m, kind) => gateMail(m, kind, { packs: ["core"], canaries: [] });

describe("case alerts when their history is full", () => {
  const keysOf = (w: ReturnType<typeof world>) => sentSetOf(w.bucket.getJson(w.legacy())) ?? new Set<string>();

  it("alerts on a new attack when 5,000 closed cases are on record", async () => {
    const w = world();
    w.fill({ closed: upTo(5000, (i) => ({ case_id: idOf(i), at: at(-40 * DAY_MS) })) });
    await (await w.stage()).commit();
    await w.sweep();
    expect(w.seen).toHaveLength(1);
    expect(w.rows()).toMatchObject([{ state: "provider_accepted" }]);
    expect(w.outbox()).toMatchObject({ discovery: "complete", closed: [] });
  });

  it("makes room for a new case when 5,000 cases closed inside 30 days", async () => {
    const w = world();
    const closed = upTo(5000, (i) => ({ case_id: idOf(i), at: at(-5 * DAY_MS + i) }));
    w.fill({ closed, blind_ended: closed });
    await (await w.stage("full", {}, { status: "active_attack" })).commit();
    const shut = await w.stage(
      "log",
      { candidates: [], closed: [{ case_id: SHA_B, at: at(-1000) }] },
      { case_id: SHA_B, status: "closed" },
    );
    await shut.commit();
    await w.sweep();
    expect(w.seen).toHaveLength(1);
    const kept = w.outbox().closed.map((c) => c.case_id);
    expect(kept).toHaveLength(4501);
    expect(kept).toEqual(expect.arrayContaining([idOf(4999), SHA_B]));
    expect(kept).not.toContain(idOf(0));
  });

  it("alerts when the previous release's record holds 2,500 closed pages", async () => {
    const w = world();
    const old = at(-40 * DAY_MS);
    w.bucket.putJson(w.legacy(), { v: 1, sent: upTo(2500, (i) => [page(idOf(i), old), close(idOf(i), old)]).flat() });
    await (await w.stage()).commit();
    await w.sweep();
    expect(w.seen).toHaveLength(1);
    expect(w.rows()).toMatchObject([{ state: "provider_accepted" }]);
    expect([...keysOf(w)]).toEqual([`${SHA_A}|under_attack|${since}`]);
  });

  it("makes room inside 30 days by dropping the oldest closed pages", async () => {
    const w = world();
    const from = at(-6 * DAY_MS);
    const closed = upTo(2500, (i) => ({ case_id: idOf(i), at: at(-5 * DAY_MS + i) }));
    w.fill({ closed });
    w.bucket.putJson(w.legacy(), {
      v: 1,
      sent: upTo(2500, (i) => [page(idOf(i), from), close(idOf(i), from)]).flat(),
    });
    await (await w.stage()).commit();
    await w.sweep();
    expect(w.seen).toHaveLength(1);
    const keys = keysOf(w);
    expect(keys.size).toBe(4999);
    expect(keys.has(page(idOf(0), from).key) || keys.has(close(idOf(0), from).key)).toBe(false);
    expect(keys.has(page(idOf(2499), from).key) && keys.has(close(idOf(2499), from).key)).toBe(true);
  });

  it("never drops an open page, and says so by holding the alert", async () => {
    const w = world();
    const old = at(-40 * DAY_MS);
    const sent = upTo(5000, (i) => page(idOf(i), old));
    w.bucket.putJson(w.legacy(), { v: 1, sent });
    await (await w.stage()).commit();
    await expect(w.sweep()).rejects.toThrow("Legacy notice ledger is full");
    expect(w.seen).toEqual([]);
    expect(keysOf(w)).toEqual(new Set(sent.map((e) => e.key)));
  });

  it("never leaves a page without its close, nor one whose page is in the other profile's record", async () => {
    const w = world();
    const old = at(-40 * DAY_MS);
    const shared = idOf(1);
    w.fill({ closed: upTo(3, (i) => ({ case_id: idOf(i), at: at(-39 * DAY_MS) })) });
    w.bucket.putJson(w.legacy(), { v: 1, sent: upTo(3, (i) => page(idOf(i), old)) });
    w.bucket.putJson(w.legacy("log"), { v: 1, sent: [page(shared, old)] });
    await (await w.stage()).commit();
    await w.sweep();
    expect(w.seen).toHaveLength(1);
    expect(keysOf(w)).toEqual(
      new Set([page(shared, old).key, close(shared, old).key, `${SHA_A}|under_attack|${since}`]),
    );
    expect(w.outbox().closed.map((c) => c.case_id)).toContain(shared);
  });

  it("keeps a page and its close while the other profile's record holds either one", async () => {
    const w = world();
    const old = at(-40 * DAY_MS);
    const [byPage, byClose, alone] = [idOf(1), idOf(2), idOf(3)];
    const pairs = [byPage, byClose, alone].map((id) => [page(id, old), close(id, old)]);
    w.fill({ closed: [byPage, byClose, alone].map((case_id) => ({ case_id, at: at(-39 * DAY_MS) })) });
    w.bucket.putJson(w.legacy(), { v: 1, sent: pairs.flat() });
    w.bucket.putJson(w.legacy("log"), { v: 1, sent: [page(byPage, old), close(byClose, old)] });
    await w.sweep();
    expect(keysOf(w)).toEqual(new Set(pairs.slice(0, 2).flatMap((pair) => pair.map((e) => e.key))));
  });

  it("still alerts once on a reopened case after its history is pruned", async () => {
    const w = world();
    const old = at(-40 * DAY_MS);
    w.fill({ closed: [{ case_id: SHA_A, at: at(-39 * DAY_MS) }] });
    w.bucket.putJson(w.legacy(), { v: 1, sent: [page(SHA_A, old), close(SHA_A, old)] });
    // The first sweep empties the previous release's record, the second the closing time nothing names.
    await w.sweep();
    await w.sweep();
    expect(keysOf(w).size).toBe(0);
    expect(w.outbox().closed).toEqual([]);
    await (await w.stage()).commit();
    await w.sweep();
    await w.sweep();
    expect(w.seen).toHaveLength(1);
  });

  it("prunes an ended Blinded page of an install that never closed a case", async () => {
    const w = world();
    const old = at(-40 * DAY_MS);
    const key = `${SHA_B}|blinded|${old}`;
    w.fill({ blind_ended: [{ case_id: SHA_B, at: at(-39 * DAY_MS) }] });
    w.bucket.putJson(w.legacy(), { v: 1, sent: [{ key, since: old }] });
    await w.sweep();
    expect(keysOf(w).size).toBe(0);
  });

  it("writes a new marker when one entry leaves as one arrives", async () => {
    const w = world();
    const old = at(-40 * DAY_MS);
    const recent = at(-2 * DAY_MS);
    // One Blinded page leaves by age as the close of a recent page arrives.
    w.fill({
      closed: [{ case_id: SHA_A, at: at(-DAY_MS) }],
      blind_ended: [{ case_id: SHA_B, at: at(-39 * DAY_MS) }],
    });
    w.bucket.putJson(w.legacy(), {
      v: 1,
      sent: [{ key: `${SHA_B}|blinded|${old}`, since: old }, page(SHA_A, recent)],
    });
    await w.sweep();
    expect(keysOf(w)).toEqual(new Set([page(SHA_A, recent).key, close(SHA_A, recent).key]));
  });

  // The settled rows of closed cases, each as large as a row gets, and the closing time of each.
  function settled(n: number) {
    const rows = upTo(n, (i) => ({
      id: idOf(i),
      episode: idOf(i),
      notice_id: idOf(i),
      case_id: idOf(i),
      case_sha256: SHA_B,
      kind: "under_attack" as const,
      since: at(-6 * DAY_MS),
      severity: "critical" as const,
      source_profile: "full" as const,
      source_run_id: ulid(epoch - 6 * DAY_MS, new Uint8Array(10)),
      detected_at: at(-6 * DAY_MS),
      committed_at: at(-6 * DAY_MS + i),
      state: "provider_accepted" as const,
      attempt_at: at(-6 * DAY_MS),
      acknowledged_at: at(-6 * DAY_MS),
      target: { channel_id: "C-00000000", fp: SHA_B },
      tries: [{ at: at(-6 * DAY_MS), outcome: "provider_accepted" as const }],
    }));
    return { rows, closed: rows.map((r) => ({ case_id: r.case_id, at: at(-5 * DAY_MS) })) };
  }

  it("makes room when the record is near 4 MiB", async () => {
    const w = world();
    const one = JSON.stringify(settled(1)).length;
    const o = settled(Math.floor((CASE_OUTBOX_MAX_BYTES - 1500) / one));
    w.fill(o);
    expect(o.rows.length).toBeLessThan(5000);
    expect(JSON.stringify(w.outbox()).length).toBeGreaterThan(CASE_OUTBOX_MAX_BYTES - 200_000);
    for (let i = 0; i < 200; i++) w.start("log", ulid(epoch - 60_000 + i, new Uint8Array(10)));
    await (await w.stage()).commit();
    await w.sweep();
    expect(w.seen).toHaveLength(1);
    // The oldest settled alerts went, and the closing times stayed.
    expect(w.rows().some((r) => r.case_id === idOf(0))).toBe(false);
    expect(w.outbox().closed).toHaveLength(o.closed.length);
  });

  it("keeps an ended case's sent email on record while its Slack alert still waits", async () => {
    const w = world();
    const posts: string[] = [];
    const down = slackTo(posts, { resolve: () => Promise.reject(new Error("EAI_AGAIN")) });
    await (await w.stage()).commit();
    await w.sweep(w.mail, true, undefined, { slack: down });
    const o = w.outbox();
    // Enough settled alerts to prune, all recorded after this one: it would be the first to go.
    const old = settled(Math.floor((3.5 * 1024 * 1024) / JSON.stringify(settled(1).rows).length));
    w.fill({
      ...o,
      rows: [...o.rows.map((r) => ({ ...r, committed_at: at(-20 * DAY_MS) })), ...old.rows],
      closed: [{ case_id: SHA_A, at: at(0) }, ...old.closed.slice(0, 1)],
    });
    await w.sweep(w.mail, true, undefined, { slack: slackTo(posts) });
    expect(posts).toHaveLength(1);
    // The one settled alert of an ended case went.
    expect(w.rows().some((r) => r.case_id === idOf(0))).toBe(false);
    expect(
      w
        .rows()
        .filter((r) => r.case_id === SHA_A)
        .map((r) => r.state),
    ).toEqual(["provider_accepted", "provider_accepted"]);
  });

  // Emails that the provider took, each of a case that is still open.
  const openEmails = (n: number): CaseNoticeOutbox["rows"] =>
    settled(n).rows.map(({ target: _, notice_id: _notice, ...email }) => email);
  // An attack that a scan judged at `judged`, and that a shorter scan, started later, saw closed at `ended`.
  const [ended, judged] = [at(2 * 60_000), at(20 * 60_000)];

  it("drops an alert whose attack closed between its onset and its detection, and emails a new case", async () => {
    const w = world();
    w.advance(3_600_000);
    const rows = openEmails(5000);
    const over = { ...(rows[0] as (typeof rows)[number]), since, detected_at: judged, committed_at: judged };
    w.fill({ rows: [over, ...rows.slice(1)], closed: [{ case_id: over.case_id, at: ended }] });
    await (await w.stage()).commit();
    await w.sweep();
    expect(w.seen).toHaveLength(1);
    expect(w.outbox().checked.every((r) => r.processed)).toBe(true);
    const ids = new Set(w.rows().map((r) => r.id));
    expect(ids.size).toBe(5000);
    expect(ids.has(over.id)).toBe(false);
    expect(rows.slice(1).every((r) => ids.has(r.id))).toBe(true);
    expect(w.rows().find((r) => r.case_id === SHA_A)).toMatchObject({ state: "provider_accepted" });
  }, 60_000);

  it("keeps such an alert in a full record until its own scan is read in full, and never emails it twice", async () => {
    const w = world();
    const posts: string[] = [];
    const unreadable = { slack: { ...slackTo(posts), signed: null } };
    w.fill({ rows: openEmails(4999) });
    w.advance(3_600_000);
    const attack = {
      case_id: SHA_A,
      case_sha256: SHA_B,
      kind: "under_attack" as const,
      since,
      severity: "critical" as const,
      draft: { subject: "Warden: Under attack", lines: ["A case was judged and committed."] },
    };
    const long = await w.stage("full", { detected_at: judged, candidates: [attack] });
    await long.commit();
    const shut = { candidates: [], detected_at: ended, closed: [{ case_id: SHA_A, at: ended }] };
    await (await w.stage("log", shut, { status: "closed" })).commit();
    await w.sweep(w.mail, true, undefined, unreadable);
    expect(w.seen).toHaveLength(1);
    expect(w.outbox().closed).toEqual([{ case_id: SHA_A, at: ended }]);
    expect(w.outbox().checked.find((r) => r.run_id === long.run_id)).toMatchObject({ processed: false });

    await (await w.stage("full", {}, { case_id: SHA_B })).commit();
    for (let i = 0; i < 3; i++) await w.sweep(w.mail, true, undefined, unreadable);
    expect(w.seen).toHaveLength(2);
    expect(w.rows().filter((r) => r.case_id === SHA_B)).toMatchObject([{ state: "provider_accepted" }]);
  }, 60_000);

  const manyUrls = (n: number) => upTo(n, (i) => `${HOOK.slice(0, -2)}${String(i).padStart(2, "0")}`);
  const emailRows = (w: ReturnType<typeof world>) => w.rows().filter((r) => r.target === undefined);
  const full = async (w: ReturnType<typeof world>) => {
    const status = await w.status();
    if (status === "unread") throw new Error("the record is not readable");
    return caseNoticeSignals(status, epoch, "111122223333" as Parameters<typeof caseNoticeSignals>[2]).some(
      (s) => s.subject === "case_alert.record.full",
    );
  };
  // One open case's settled email and `n` alerts of it that still wait on channels.
  function backlog(
    n: number,
    email: "provider_accepted" | "failed" = "provider_accepted",
    tried = 0,
  ): CaseNoticeOutbox["rows"] {
    const {
      target: _,
      notice_id: _notice,
      acknowledged_at,
      ...first
    } = settled(1).rows[0] as ReturnType<typeof settled>["rows"][number];
    const { attempt_at: _at, tries: _tries, ...waiting } = first;
    const tries = upTo(CASE_NOTICE_TRY_MAX, () => ({ at: first.since, outcome: "send_failed" as const }));
    return [
      email === "failed" ? { ...first, state: email, tries } : { ...first, acknowledged_at },
      ...upTo(n, (i) => ({
        ...waiting,
        id: idOf(i + 1),
        notice_id: first.id,
        target: { channel_id: `C-${idOf(i).slice(-8)}`, fp: SHA_B },
        state: "pending" as const,
        ...(tried === 0 ? {} : { tries: tries.slice(0, tried) }),
      })),
    ];
  }

  it("emails 200 new cases that go to 25 channels each, and adds each channel's alerts once as room appears", async () => {
    const w = world();
    const ids = upTo(200, idOf);
    const slack = slackTo([], { urls: manyUrls(25), resolve: () => Promise.reject(new Error("EAI_AGAIN")) });
    await (await w.stage("full", {}, {}, undefined, ids)).commit();
    await w.sweep(w.mail, true, undefined, { slack });
    expect(w.seen).toHaveLength(10);
    expect(new Set(emailRows(w).map((r) => r.case_id))).toEqual(new Set(ids));
    expect(await full(w)).toBe(true);
    const added = new Set<string>();
    let rounds = 0;
    while (added.size < 5000 && ++rounds < 10) {
      const o = w.outbox();
      const waiting = o.rows.filter((r) => r.target !== undefined && r.state === "pending");
      expect(waiting.filter((r) => added.has(r.id))).toEqual([]);
      for (const r of waiting) added.add(r.id);
      w.fill({
        ...o,
        rows: o.rows.map((r) => {
          const { withheld_reason: _, ...row } = r;
          return { ...row, state: "provider_accepted", attempt_at: at(0), acknowledged_at: at(0) };
        }),
      });
      await w.sweep(w.mail, true, undefined, { slack });
    }
    expect(added.size).toBe(5000);
    expect(w.outbox().checked.every((r) => r.processed)).toBe(true);
    expect(emailRows(w)).toHaveLength(200);
    expect(await full(w)).toBe(false);
  }, 60_000);

  it("drops only as much settled history as new alerts to many channels need", async () => {
    const w = world();
    const history = settled(4000);
    w.fill(history);
    const ids = upTo(20, (i) => idOf(9000 + i));
    await (await w.stage("full", {}, {}, undefined, ids)).commit();
    const slack = slackTo([], { urls: manyUrls(25), resolve: () => Promise.reject(new Error("EAI_AGAIN")) });
    await w.sweep(w.mail, true, undefined, { slack });
    expect(w.rows().filter((r) => ids.includes(r.case_id))).toHaveLength(520);
    expect(w.rows().filter((r) => !ids.includes(r.case_id)).length).toBeGreaterThan(1000);
    expect(await full(w)).toBe(false);
  }, 60_000);

  it("emails a new case when alerts that wait on channels fill the record", async () => {
    const one = JSON.stringify(backlog(100, "provider_accepted", 7).slice(1)).length / 100;
    const byBytes = Math.floor((CASE_OUTBOX_MAX_BYTES - 4000) / one);
    expect(byBytes).toBeLessThan(4000);
    for (const rows of [backlog(4999), backlog(byBytes, "provider_accepted", 7)]) {
      const w = world();
      w.fill({ rows });
      await (await w.stage()).commit();
      const onShed = vi.fn();
      await w.sweep(w.mail, true, undefined, { onShed });
      expect(w.seen).toHaveLength(1);
      expect(onShed).toHaveBeenCalledExactlyOnceWith(expect.any(Number));
      expect(onShed.mock.calls[0]?.[0]).toBeGreaterThan(0);
    }
  });

  it("emails a reopened attack while an earlier run's channel alerts still wait for room", async () => {
    const w = world();
    const slack = slackTo([], { resolve: () => Promise.reject(new Error("EAI_AGAIN")) });
    const more = { slack };
    w.fill({ rows: backlog(2300, "failed") });
    await (await w.stage()).commit();
    await w.sweep(w.mail, true, undefined, more);
    expect(w.seen).toHaveLength(1);
    expect(w.rows().some((r) => r.case_id === SHA_A && r.target !== undefined)).toBe(false);
    w.advance(10_000);
    const ended = { candidates: [], closed: [{ case_id: SHA_A, at: at(9_000) }] };
    await (await w.stage("log", ended, { status: "closed" })).commit();
    w.advance(10_000);
    await (await w.stage()).commit();
    await w.sweep(w.mail, true, undefined, more);
    expect(w.seen).toHaveLength(2);
  });

  // Runs from before the fixtures' own, whose commit cannot be read.
  const unread = (n: number, affected: readonly string[]): CaseNoticeOutbox["checked"] =>
    upTo(n, (i) => ({
      profile: "full" as const,
      run_id: ulid(epoch - 60_000 + i, new Uint8Array(10)),
      checked_at: at(-60_000),
      processed: false,
      inspected: true as const,
      affected: [...affected],
    }));
  const bytesOf = (w: ReturnType<typeof world>) =>
    new TextEncoder().encode(JSON.stringify(w.bucket.getJson(w.key))).length;

  it("sends queued and new emails when 124 unread runs of 500 cases each fill the record", async () => {
    const w = world();
    await (await w.stage()).commit();
    await w.sweep({ ...w.mail, publish: null });
    expect(w.rows()).toMatchObject([{ state: "pending" }]);
    const others = upTo(500, (i) => idOf(1000 + i));
    const runs = unread(124, others);
    w.fill({ ...w.outbox(), checked: [...runs, ...w.outbox().checked] });
    expect(bytesOf(w)).toBeGreaterThan(CASE_OUTBOX_MAX_BYTES - 64 * 1024);
    // One more run whose cases can be read and whose commit cannot.
    await w.stage("log", {}, {}, ulid(epoch - 50_000, new Uint8Array(10)), others);
    await w.sweep();
    expect(w.seen).toHaveLength(1);
    expect(await full(w)).toBe(true);
    await (await w.stage("full", {}, { case_id: SHA_B })).commit();
    for (let i = 0; i < 20; i++) {
      await w.sweep();
      expect(bytesOf(w)).toBeLessThan(CASE_OUTBOX_MAX_BYTES - 512 * 1024);
    }
    expect(w.seen).toHaveLength(2);
    // The oldest runs keep their cases, and still hold them back.
    const kept = w.outbox().checked.filter((r) => r.affected?.length === 500);
    expect(kept.length).toBeGreaterThan(20);
    expect(kept.map((r) => r.run_id).sort()).toEqual(runs.slice(0, kept.length).map((r) => r.run_id));
    await (await w.stage("full", {}, { case_id: idOf(1000) })).commit();
    await w.sweep();
    expect(w.seen).toHaveLength(2);
  }, 60_000);

  it("gives a run its cases back once older runs are read", async () => {
    const w = world();
    const others = upTo(500, (i) => idOf(1000 + i));
    w.fill({ checked: unread(124, others) });
    const last = await w.stage("log", {}, {}, ulid(epoch - 50_000, new Uint8Array(10)), others);
    await w.sweep();
    const own = () => w.outbox().checked.find((r) => r.run_id === last.run_id)?.affected;
    expect(own()).toEqual([]);
    w.fill({ ...w.outbox(), checked: w.outbox().checked.slice(-1) });
    await w.sweep();
    expect(own()).toHaveLength(500);
    expect(await full(w)).toBe(false);
  });

  it("sends a queued email while the list of runs is full, and says the record is full", async () => {
    const w = world();
    await (await w.stage()).commit();
    await w.sweep({ ...w.mail, publish: null });
    w.fill({ ...w.outbox(), checked: [...w.outbox().checked, ...unread(4998, [SHA_B])] });
    for (const id of ["1", "2", "3"]) await w.stage("log", {}, { case_id: id.repeat(64) });
    await w.sweep();
    expect(w.seen).toHaveLength(1);
    expect(w.outbox()).toMatchObject({ discovery: "partial", catalogued: false });
    expect(w.outbox().checked).toHaveLength(5000);
    expect(await full(w)).toBe(true);
  });

  it("raises nothing for a long list of runs that is still being read, or for history that can leave", async () => {
    const w = world();
    w.bucket.pageSize = 4;
    w.fill({ checked: unread(4600, []).map(({ affected: _, inspected: _i, ...r }) => ({ ...r, processed: true })) });
    for (let i = 0; i < 6; i++) await w.stage("full", {}, { case_id: i.toString(16).repeat(64) });
    await w.sweep();
    expect(w.outbox().discovery).toBe("partial");
    expect(w.outbox().checked).toHaveLength(4604);
    expect(await full(w)).toBe(false);
    // Settled alerts leave as soon as room is needed, so they are no lack of it, even past the mark for channel alerts.
    const waits = unread(1, [SHA_A]).map((r) => ({ ...r, applied: [] }));
    const history = settled(Math.floor((3.25 * 1024 * 1024) / JSON.stringify(settled(1)).length));
    w.fill({ ...history, checked: waits, discovery: "partial" });
    expect(bytesOf(w)).toBeGreaterThan(3.1 * 1024 * 1024);
    expect(bytesOf(w)).toBeLessThan(CASE_OUTBOX_MAX_BYTES);
    expect(await w.status()).toMatchObject({ atCapacity: false, accepted: history.rows.length, waitingForCommit: 1 });
    expect(await full(w)).toBe(false);
  });

  it("raises no full record for alerts that wait only on channels that cannot be read", async () => {
    const w = world();
    const slack = slackTo([], { resolve: () => Promise.reject(new Error("EAI_AGAIN")) });
    // Within 64 KiB of the mark, with room for more alerts.
    const one = JSON.stringify(backlog(100).slice(1)).length / 100 + 760;
    w.fill({ rows: backlog(Math.floor((3 * 1024 * 1024 - 40_000) / one)) });
    await (await w.stage()).commit();
    await w.sweep(w.mail, true, undefined, { slack: { ...slack, signed: null } });
    expect(w.seen).toHaveLength(1);
    expect(w.outbox().checked).toMatchObject([{ processed: false, applied: [] }]);
    expect(await full(w)).toBe(false);
    // Their alerts find room once the channels are read.
    await w.sweep(w.mail, true, undefined, { slack });
    expect(w.outbox().checked).toMatchObject([{ processed: true }]);
    expect(w.rows().filter((r) => r.case_id === SHA_A)).toHaveLength(2);
    expect(await full(w)).toBe(false);
  });

  it("raises no full record for unread channels while the runs are still being listed", async () => {
    const w = world();
    w.bucket.pageSize = 1;
    const slack = slackTo([], { resolve: () => Promise.reject(new Error("EAI_AGAIN")) });
    const one = JSON.stringify(backlog(100).slice(1)).length / 100 + 760;
    w.fill({ rows: backlog(Math.floor((3 * 1024 * 1024 - 40_000) / one)) });
    for (const case_id of [SHA_A, SHA_B]) await (await w.stage("full", {}, { case_id })).commit();
    const unreadable = { slack: { ...slack, signed: null } };
    await w.sweep(w.mail, true, undefined, unreadable);
    expect(w.seen).toHaveLength(1);
    expect(w.outbox()).toMatchObject({ discovery: "partial", checked: [{ processed: false, applied: [] }] });
    expect(await full(w)).toBe(false);
    await w.sweep(w.mail, true, undefined, unreadable);
    expect(w.seen).toHaveLength(2);
    expect(w.outbox().discovery).toBe("complete");
    expect(await full(w)).toBe(false);
    await w.sweep(w.mail, true, undefined, { slack });
    expect(w.outbox().checked).toMatchObject([{ processed: true }, { processed: true }]);
    expect(await full(w)).toBe(false);
  });

  it("keeps saying the record is full while more refused runs wait than one sweep reads", async () => {
    const w = world();
    const slack = slackTo([], { resolve: () => Promise.reject(new Error("EAI_AGAIN")) });
    w.fill({ rows: backlog(2300, "failed") });
    for (let i = 0; i < 12; i++) await (await w.stage("full", {}, { case_id: idOf(9000 + i) })).commit();
    for (let i = 0; i < 6; i++) {
      await w.sweep(w.mail, true, undefined, { slack });
      expect(await full(w)).toBe(true);
    }
    await w.sweep(w.mail, false);
    expect(await full(w)).toBe(true);
    w.fill({ ...w.outbox(), rows: w.rows().filter((r) => r.source_run_id !== backlog(0)[0]?.source_run_id) });
    for (let i = 0; i < 2; i++) await w.sweep(w.mail, true, undefined, { slack });
    expect(w.outbox().checked.every((r) => r.processed)).toBe(true);
    expect(await full(w)).toBe(false);
  }, 60_000);

  it("counts the cases a run's rows prove before it gives any run its list", () => {
    const lists = unread(46, upTo(500, idOf));
    const run_id = ulid(epoch - 1000, new Uint8Array(10));
    const [row] = backlog(0);
    if (row === undefined) throw new Error("no row");
    const ids = upTo(499, (i) => idOf(5000 + i));
    const outbox = CaseNoticeOutbox.parse({
      v: 1,
      rows: ids.map((id) => ({ ...row, id, episode: id, case_id: id, source_run_id: run_id })),
      checked: [
        ...lists,
        { ...(lists[0] as (typeof lists)[number]), run_id, affected: upTo(500, (i) => idOf(5000 + i)), applied: ids },
      ],
      closed: [],
      discovery: "complete",
      cursors: {},
    });
    const cap = 1.5 * 1024 * 1024;
    expect((46 * 500 + 499) * 67).toBeGreaterThan(cap);
    const { checked } = boundScopes(outbox);
    const listed = checked.flatMap((r) => [...(r.affected ?? []), ...(r.applied ?? [])]);
    expect(listed.length * 67).toBeLessThanOrEqual(cap);
    expect(checked.filter((r) => r.affected?.length === 500).map((r) => r.run_id)).toEqual(
      lists.slice(0, 45).map((r) => r.run_id),
    );
    expect(checked.at(-1)).toMatchObject({ affected: [], applied: ids });
  });

  // Runs that nobody could read yet, on record as waiting: one for each case, a millisecond apart from `from`. Each is
  // read in full once its commit lands.
  async function waitingRuns(w: ReturnType<typeof world>, ids: readonly string[], from: number) {
    const runs: Awaited<ReturnType<typeof w.stage>>[] = [];
    for (const [i, id] of ids.entries())
      runs.push(await w.stage("full", {}, { case_id: id }, ulid(from + i, new Uint8Array(10))));
    const checked = unread(runs.length, []).map((r, i) => ({
      ...r,
      run_id: runs[i]?.run_id ?? "",
      affected: [ids[i] ?? ""],
    }));
    return {
      checked,
      commit: async () => {
        for (const r of runs) await r.commit();
      },
    };
  }
  const waitingFor = (w: ReturnType<typeof world>) => w.outbox().checked.filter((r) => !r.processed).length;
  const listed = (w: ReturnType<typeof world>, run_id: string) => w.outbox().checked.some((r) => r.run_id === run_id);

  it("reads a full list of unread runs from the oldest on, and makes room for a new attack", async () => {
    const w = world();
    const old = await waitingRuns(w, upTo(24, idOf), epoch - 5 * DAY_MS);
    // Behind them, runs that stay unread.
    const rest = unread(4976, [SHA_B]).map((r, i) => ({
      ...r,
      run_id: ulid(epoch - 4 * DAY_MS + i, new Uint8Array(10)),
    }));
    w.fill({ checked: [...old.checked, ...rest], catalogued: true });
    const fresh = await w.stage("log");
    await fresh.commit();
    await w.sweep();
    expect(w.seen).toEqual([]);
    expect(listed(w, fresh.run_id)).toBe(false);
    expect(w.outbox()).toMatchObject({ discovery: "partial", catalogued: false });
    expect(await full(w)).toBe(true);
    // Their commits can be read from now on. The list stays full of other runs that cannot.
    await old.commit();
    w.fill({ ...w.outbox(), checked: [...w.outbox().checked].sort((a, b) => (a.run_id < b.run_id ? -1 : 1)) });
    const left: number[] = [];
    for (let i = 0; i < 6; i++) {
      await w.sweep();
      left.push(waitingFor(w));
    }
    expect(left[0]).toBe(4992);
    expect(left.at(-1)).toBe(4976);
    expect(w.seen).toHaveLength(25);
    expect(w.rows().find((r) => r.source_run_id === fresh.run_id)).toMatchObject({ state: "provider_accepted" });
  }, 120_000);

  it("recovers in full from a full list of runs: every alert goes once, in order, and none is listed again", async () => {
    const w = world();
    const old = await waitingRuns(w, upTo(20, idOf), epoch - 5 * DAY_MS);
    const read = unread(4980, []).map(({ affected: _, inspected: _i, ...r }, i) => ({
      ...r,
      run_id: ulid(epoch - 4 * DAY_MS + i, new Uint8Array(10)),
      processed: true,
    }));
    // One of the runs already read is still in the store, where a listing from the start would find it.
    const again = await w.stage("full", {}, { case_id: idOf(500) }, read[0]?.run_id);
    await again.commit();
    // A run that starts before some of the waiting ones, and the newest.
    const early = await w.stage("log", {}, { case_id: idOf(600) }, ulid(epoch - 5 * DAY_MS + 10, new Uint8Array(10)));
    const fresh = await w.stage("log", {}, { case_id: idOf(601) });
    w.fill({ checked: [...old.checked, ...read], catalogued: true });
    for (const run of [early, fresh]) await run.commit();
    await w.sweep();
    await old.commit();
    for (let i = 0; i < 6; i++) await w.sweep();
    expect(w.outbox()).toMatchObject({ discovery: "complete", catalogued: true });
    expect(waitingFor(w)).toBe(0);
    expect(w.outbox().checked.length).toBeLessThan(5000);
    expect(listed(w, again.run_id)).toBe(false);
    expect(w.rows().map((r) => r.case_id)).toEqual(expect.arrayContaining([...upTo(20, idOf), idOf(600), idOf(601)]));
    expect(w.rows()).toHaveLength(22);
    expect(w.seen).toHaveLength(22);
    expect(await full(w)).toBe(false);
  }, 120_000);

  it("lets the last run read in full leave a full list, and keeps the profile's place without it", async () => {
    const w = world();
    const anchor = await w.stage("full", {}, { case_id: SHA_B }, ulid(epoch - 2 * DAY_MS, new Uint8Array(10)));
    await anchor.commit();
    await w.sweep();
    expect(w.outbox().checked).toMatchObject([{ run_id: anchor.run_id, processed: true }]);
    expect(w.seen).toHaveLength(1);
    // Unread runs take every other place, before the anchor and after it.
    const rest = unread(4999, [SHA_B]).map((r, i) => ({
      ...r,
      run_id: ulid(epoch - (i % 2 === 0 ? 3 : 1.5) * DAY_MS + i, new Uint8Array(10)),
    }));
    w.fill({ ...w.outbox(), checked: [...w.outbox().checked, ...rest] });
    const fresh = await w.stage();
    await fresh.commit();
    for (let i = 0; i < 2; i++) await w.sweep();
    expect(listed(w, anchor.run_id)).toBe(false);
    expect(listed(w, fresh.run_id)).toBe(true);
    expect(w.outbox().checked).toHaveLength(5000);
    expect(w.outbox().discovery).toBe("complete");
    // The run that left does not come back once there is room, and its case is not alerted again.
    w.fill({ ...w.outbox(), checked: w.outbox().checked.filter((r) => r.run_id === fresh.run_id) });
    for (let i = 0; i < 3; i++) await w.sweep();
    expect(listed(w, anchor.run_id)).toBe(false);
    expect(w.seen).toHaveLength(2);
    expect(waitingFor(w)).toBe(0);
  }, 60_000);

  it("lets a run read in full leave for an earlier run that was found late", async () => {
    const w = world();
    const anchor = await w.stage("full", {}, { case_id: SHA_B }, ulid(epoch - 2 * DAY_MS, new Uint8Array(10)));
    const early = await w.stage("log", {}, {}, ulid(epoch - 3 * DAY_MS, new Uint8Array(10)));
    const own = await w.stage("full", {}, { case_id: idOf(7) }, ulid(epoch - 3 * DAY_MS + 1, new Uint8Array(10)));
    for (const run of [anchor, early, own]) await run.commit();
    const read = unread(2, []).map(({ affected: _, inspected: _i, ...r }, i) => ({
      ...r,
      run_id: i === 0 ? anchor.run_id : ulid(epoch - 2 * DAY_MS + 1, new Uint8Array(10)),
      processed: true,
    }));
    const rest = unread(4998, [idOf(9)]).map((r, i) => ({
      ...r,
      run_id: ulid(epoch - 1.5 * DAY_MS + i, new Uint8Array(10)),
    }));
    w.fill({ checked: [...read, ...rest] });
    await w.sweep();
    expect([early, own].map((r) => listed(w, r.run_id))).toEqual([true, true]);
    expect(read.map((r) => listed(w, r.run_id))).toEqual([false, false]);
    expect(w.seen).toHaveLength(2);
    expect(w.outbox().catalogued).toBe(true);
  }, 60_000);

  it("reads the run that found the last place when the other profile's run of the same id found none", async () => {
    const w = world();
    w.fill({
      checked: unread(4999, [SHA_B]).map((r, i) => ({ ...r, run_id: ulid(epoch - DAY_MS + i, new Uint8Array(10)) })),
    });
    const full_ = await w.stage();
    const log = await w.stage("log", {}, { case_id: idOf(1) }, full_.run_id);
    for (const run of [full_, log]) await run.commit();
    await w.sweep();
    expect(w.outbox().checked).toHaveLength(5000);
    expect(w.rows()).toMatchObject([{ source_profile: "full", source_run_id: full_.run_id, case_id: SHA_A }]);
    expect(w.seen).toHaveLength(1);
    expect(await full(w)).toBe(true);
  }, 60_000);

  it("keeps the last places in the list for runs that no unlisted run can come before", async () => {
    const w = world();
    const held = unread(4871, [SHA_B]).map((r, i) => ({
      ...r,
      run_id: ulid(epoch - 4 * DAY_MS + i, new Uint8Array(10)),
    }));
    w.fill({ checked: held, catalogued: true });
    const early = await w.stage("log", {}, {}, ulid(epoch - 5 * DAY_MS, new Uint8Array(10)));
    await early.commit();
    for (let i = 0; i < 3; i++) await w.stage("full", {}, { case_id: idOf(i) });
    const { listKeys } = StateStore.prototype;
    const list = vi.spyOn(StateStore.prototype, "listKeys").mockImplementation(async function (
      this: StateStore,
      ...args
    ) {
      if (args[0] === stateKeys.caseNoticeIntents(this.withProfile("log").scope)) throw new Error("listing failed");
      return await listKeys.apply(this, args);
    });
    await w.sweep();
    expect(w.outbox()).toMatchObject({ ownership: "held", discovery: "partial" });
    expect(w.outbox().checked).toHaveLength(4872);
    list.mockRestore();
    await w.sweep();
    expect(w.rows()).toMatchObject([{ source_run_id: early.run_id, state: "provider_accepted" }]);
  }, 60_000);

  // An attack whose channel had no room when it was found, and which ended before there was any.
  async function endedWithoutRoom(w: ReturnType<typeof world>, mail: MailSendDeps, slack: SweepInput["slack"]) {
    w.fill({ rows: backlog(2300, "failed") });
    await (await w.stage()).commit();
    await w.sweep(mail, true, undefined, { slack });
    expect(w.rows().filter((r) => r.case_id === SHA_A)).toHaveLength(1);
    w.advance(10_000);
    const ended = { candidates: [], closed: [{ case_id: SHA_A, at: at(9_000) }] };
    await (await w.stage("log", ended, { status: "closed" })).commit();
    await w.sweep(mail, true, undefined, { slack });
    expect(w.outbox().closed.map((c) => c.case_id)).toContain(SHA_A);
  }

  it("posts to a channel once it has room when the attack ended and nobody took its email", async () => {
    const w = world();
    const posts: string[] = [];
    const slack = slackTo(posts);
    const down: MailSendDeps = { ...w.mail, publish: () => Promise.reject(new Error("throttled")) };
    await endedWithoutRoom(w, down, slack);
    // The email then runs out of tries, and settled history is cut for room: the email stays until the channel had it.
    const old = settled(Math.floor((3.5 * 1024 * 1024) / JSON.stringify(settled(1)).length));
    const [email] = w.rows().filter((r) => r.case_id === SHA_A);
    if (email === undefined) throw new Error("no email on record");
    const { retry_after: _, ...given } = email;
    const tries = upTo(CASE_NOTICE_TRY_MAX, () => ({ at: at(0), outcome: "send_failed" as const }));
    w.fill({
      ...w.outbox(),
      rows: [{ ...given, state: "failed", attempt_at: at(0), committed_at: at(-20 * DAY_MS), tries }, ...old.rows],
      closed: [...w.outbox().closed, ...old.closed],
    });
    await w.sweep(down, true, undefined, { slack });
    expect(w.rows().length).toBeLessThan(old.rows.length);
    await w.sweep(down, true, undefined, { slack });
    expect(posts).toHaveLength(1);
    expect(posts[0]).toContain("Under attack");
    expect(w.outbox().checked.every((r) => r.processed)).toBe(true);
    await w.sweep(down, true, undefined, { slack });
    expect(posts).toHaveLength(1);
  });

  it("still owes a channel its alert 30 days after an attack ended whose email nobody took", async () => {
    const w = world();
    const posts: string[] = [];
    const slack = slackTo(posts);
    const down: MailSendDeps = { ...w.mail, publish: () => Promise.reject(new Error("throttled")) };
    await endedWithoutRoom(w, down, slack);
    for (const wait of CASE_NOTICE_RETRY_WAITS_MS) {
      w.advance(wait);
      await w.sweep(down, true, undefined, { slack });
    }
    const own = () => w.rows().filter((r) => r.case_id === SHA_A);
    expect(own()).toMatchObject([{ state: "failed" }]);
    w.advance(31 * DAY_MS);
    for (let i = 0; i < 2; i++) await w.sweep(down, true, undefined, { slack });
    expect(own()).toMatchObject([{ state: "failed" }]);
    expect(w.outbox().closed.map((c) => c.case_id)).toEqual([SHA_A]);
    expect(posts).toEqual([]);
    // The other alerts are gone, so the channel has room.
    w.fill({ ...w.outbox(), rows: own() });
    for (let i = 0; i < 3; i++) await w.sweep(down, true, undefined, { slack });
    expect(posts).toHaveLength(1);
    expect(posts[0]).toContain("Under attack");
    expect(w.outbox().checked).toEqual([]);
    // Nothing is owed any more, so the alert's rows leave with their age.
    expect(own().every((r) => r.target !== undefined)).toBe(true);
    w.advance(DAY_MS);
    await w.sweep(down, true, undefined, { slack });
    expect(own()).toEqual([]);
  }, 60_000);

  it("keeps an old email on record while one of its alerts still waits on a channel", async () => {
    const w = world();
    const posts: string[] = [];
    const down = slackTo(posts, { resolve: () => Promise.reject(new Error("EAI_AGAIN")) });
    await (await w.stage()).commit();
    await w.sweep(w.mail, true, undefined, { slack: down });
    w.advance(10_000);
    const ended = { candidates: [], closed: [{ case_id: SHA_A, at: at(9_000) }] };
    await (await w.stage("log", ended, { status: "closed" })).commit();
    await w.sweep(w.mail, true, undefined, { slack: down });
    w.advance(31 * DAY_MS);
    for (let i = 0; i < 2; i++) await w.sweep(w.mail, true, undefined, { slack: down });
    expect(w.rows().map((r) => r.state)).toEqual(expect.arrayContaining(["provider_accepted", "pending"]));
    await w.sweep(w.mail, true, undefined, { slack: slackTo(posts) });
    expect(posts).toHaveLength(1);
  });

  it("posts nothing late to a channel when the attack ended and its email was taken", async () => {
    const w = world();
    const posts: string[] = [];
    await endedWithoutRoom(w, w.mail, slackTo(posts));
    expect(w.seen).toHaveLength(1);
    w.fill({ ...w.outbox(), rows: w.rows().filter((r) => r.case_id === SHA_A) });
    await w.sweep(w.mail, true, undefined, { slack: slackTo(posts) });
    expect(posts).toEqual([]);
    expect(w.outbox().checked.every((r) => r.processed)).toBe(true);
  });

  it.each(["the alert", "the fixed alert"])(
    "posts nothing late to a channel that could not be read when the attack ended and its email took %s",
    async (taken) => {
      const w = world();
      const posts: string[] = [];
      const mail: MailSendDeps = taken === "the alert" ? w.mail : { ...w.mail, gate: realGate };
      const unread = { ...slackTo(posts), signed: null };
      await (await refusedCase(w)).commit();
      await w.sweep(mail, true, undefined, { slack: unread });
      expect(w.seen).toHaveLength(1);
      w.advance(10_000);
      const ended = { candidates: [], closed: [{ case_id: SHA_A, at: at(9_000) }] };
      await (await w.stage("log", ended, { status: "closed" })).commit();
      await w.sweep(mail, true, undefined, { slack: unread });
      w.advance(31 * DAY_MS);
      for (let i = 0; i < 3; i++) await w.sweep(mail, true, undefined, { slack: slackTo(posts) });
      expect(posts).toEqual([]);
      expect(w.seen).toHaveLength(1);
      expect(w.outbox().checked.every((r) => r.processed)).toBe(true);
    },
  );

  it.each([
    ["the next run", 0],
    ["a run past those one sweep reads", 9],
  ])(
    "posts nothing late when the channels come back in the sweep that first reads the end, in %s",
    async (_, between) => {
      const w = world();
      const posts: string[] = [];
      const mail: MailSendDeps = { ...w.mail, gate: realGate };
      await (await refusedCase(w)).commit();
      await w.sweep(mail, true, undefined, { slack: { ...slackTo(posts), signed: null } });
      expect(w.seen).toHaveLength(1);
      w.advance(10_000);
      for (let i = 0; i < between; i++)
        await (await w.stage("full", { candidates: [] }, { case_id: idOf(i) })).commit();
      const ended = { candidates: [], closed: [{ case_id: SHA_A, at: at(9_000) }] };
      await (await w.stage("log", ended, { status: "closed", updated_at: at(9_000) })).commit();
      w.advance(2 * DAY_MS);
      for (let i = 0; i < 5; i++) {
        await w.sweep(mail, true, undefined, { slack: slackTo(posts) });
        const now = epoch + 10_000 + 2 * DAY_MS;
        expect(caseNoticeSignals(await w.status(), now, "111122223333" as never)).toEqual([]);
      }
      expect([w.seen.length, posts.length]).toEqual([1, 0]);
      expect(w.rows()).toHaveLength(1);
      expect(w.outbox().checked.every((r) => r.processed)).toBe(true);
      expect(w.outbox().closed).toEqual([{ case_id: SHA_A, at: at(9_000) }]);
    },
  );

  it("posts nothing late about an account that is no longer blind when its channels come back", async () => {
    const w = world();
    const posts: string[] = [];
    const blind = {
      candidates: [
        {
          case_id: SHA_A,
          case_sha256: SHA_B,
          kind: "blinded" as const,
          since,
          severity: "critical" as const,
          draft: { subject: "Warden: Blinded", lines: ["A case was judged and committed."] },
        },
      ],
    };
    await (await w.stage("full", blind, { status: "suspected", phase: "blind" })).commit();
    await w.sweep(w.mail, true, undefined, { slack: { ...slackTo(posts), signed: null } });
    expect(w.seen).toHaveLength(1);
    w.advance(10_000);
    await (await w.stage("log", { candidates: [] }, { status: "suspected" })).commit();
    w.advance(2 * DAY_MS);
    for (let i = 0; i < 2; i++) await w.sweep(w.mail, true, undefined, { slack: slackTo(posts) });
    expect(posts).toEqual([]);
    expect(w.outbox().checked.every((r) => r.processed)).toBe(true);
  });

  it("posts to channels that come back while the attack is still open, whatever later run stays unreadable", async () => {
    const w = world();
    const posts: string[] = [];
    await (await w.stage()).commit();
    await w.sweep(w.mail, true, undefined, { slack: { ...slackTo(posts), signed: null } });
    w.advance(10_000);
    // Its cases can be read and its commit cannot, so it proves no end.
    await w.stage("log", { candidates: [] }, { case_id: SHA_B });
    await w.sweep(w.mail, true, undefined, { slack: slackTo(posts) });
    expect(posts).toEqual([]);
    await w.sweep(w.mail, true, undefined, { slack: slackTo(posts) });
    expect([w.seen.length, posts.length]).toEqual([1, 1]);
  });

  it("still owes a channel its alert when the attack ended and the check refused every text of its email", async () => {
    const w = world();
    const posts: string[] = [];
    const gated: MailSendDeps = { ...w.mail, gate: () => ({ ok: false, codes: ["URL_IN_TEXT"] }) };
    const unread = { ...slackTo(posts), signed: null };
    await (await refusedCase(w)).commit();
    await w.sweep(gated, true, undefined, { slack: unread });
    w.advance(10_000);
    const ended = { candidates: [], closed: [{ case_id: SHA_A, at: at(9_000) }] };
    await (await w.stage("log", ended, { status: "closed" })).commit();
    await w.sweep(gated, true, undefined, { slack: unread });
    w.advance(31 * DAY_MS);
    for (let i = 0; i < 3; i++) await w.sweep(gated, true, undefined, { slack: slackTo(posts) });
    expect([w.seen.length, posts.length]).toEqual([0, 1]);
  });

  it("drops alerts that wait on channels once their email took the fixed alert, and keeps them when it took none", async () => {
    const [email, ...waiting] = backlog(4999);
    if (email === undefined) throw new Error("no email in the fixture");
    const { attempt_at: _, acknowledged_at: _ack, ...row } = email;
    const { tries: _tries, ...refused } = {
      ...row,
      state: "withheld" as const,
      withheld_reason: "delivery_gate" as const,
    };
    const fixed = { ...refused, tries: [{ at: at(0), outcome: "provider_accepted" as const }] };
    for (const [held, drops] of [
      [fixed, true],
      [refused, false],
    ] as const) {
      const w = world();
      w.fill({ rows: [held, ...waiting] });
      const onShed = vi.fn();
      await w.sweep(w.mail, true, undefined, { onShed });
      expect(onShed.mock.calls.length > 0).toBe(drops);
      expect(w.rows().length < 5000).toBe(drops);
    }
  });

  it("says that waiting alerts were dropped whatever fails after they are gone, and not before", async () => {
    const afterDrop = async (fail: (w: ReturnType<typeof world>) => void) => {
      const w = world();
      w.fill({ rows: backlog(4999) });
      const before = w.rows().length;
      const onShed = vi.fn();
      fail(w);
      await expect(w.sweep(w.mail, true, undefined, { onShed })).rejects.toThrow();
      w.bucket.failPut = () => null;
      const gone = before - w.rows().length;
      expect(onShed.mock.calls).toEqual(gone === 0 ? [] : [[gone]]);
      return gone;
    };
    let writes = 0;
    const second = (w: ReturnType<typeof world>) => {
      w.bucket.failPut = (key) => (key === w.key && ++writes > 1 ? new Error("write failed") : null);
    };
    expect(await afterDrop(second)).toBeGreaterThan(0);
    const never = (w: ReturnType<typeof world>) => {
      w.bucket.failPut = (key) => (key === w.key ? new Error("write failed") : null);
    };
    expect(await afterDrop(never)).toBe(0);
    // The write lands and its answer is lost, or the client repeats it and is refused.
    const { putBytesConditional } = StateStore.prototype;
    for (const repeat of [false, true]) {
      let landed = 0;
      const put = vi.spyOn(StateStore.prototype, "putBytesConditional").mockImplementation(async function (
        this: StateStore,
        ...args
      ) {
        await putBytesConditional.apply(this, args);
        if (++landed > 1) throw new Error("stopped");
        if (repeat) return await putBytesConditional.apply(this, args);
        throw new Error("answer lost");
      });
      expect(await afterDrop(() => undefined)).toBeGreaterThan(0);
      put.mockRestore();
    }
  });

  it("posts a channel alert added late although the check held back the email", async () => {
    const w = world();
    const posts: string[] = [];
    const gated: MailSendDeps = { ...w.mail, gate: () => ({ ok: false, codes: ["URL_IN_TEXT"] }) };
    w.fill({ rows: backlog(2300, "failed") });
    await (await refusedCase(w)).commit();
    const slack = slackTo(posts);
    // The text check holds back the details; the fixed alert goes, and its marker is written.
    await w.sweep({ ...gated, gate: realGate }, true, undefined, { slack });
    const own = () => w.rows().filter((r) => r.case_id === SHA_A);
    expect(own().map((r) => [r.state, r.withheld_reason])).toEqual([["withheld", "delivery_gate"]]);
    expect(await full(w)).toBe(true);
    w.fill({ ...w.outbox(), rows: own() });
    await w.sweep(gated, true, undefined, { slack });
    expect(posts).toHaveLength(1);
  });

  it.each(["found when it is sent to", "no longer signed"])(
    "keeps its marker for a channel added once there is room, when the email and the first address were refused (%s)",
    async (how) => {
      const w = world();
      const posts: string[] = [];
      const gated: MailSendDeps = { ...w.mail, gate: () => ({ ok: false, codes: ["URL_IN_TEXT"] }) };
      const urls = [HOOK, HOOK_2];
      const inside = () => Promise.resolve([{ address: "10.0.0.1", family: 4 as const }]);
      const own = () => w.rows().filter((r) => r.case_id === SHA_A);
      const settledRows = () => own().map((r) => [r.target?.channel_id, r.state, r.withheld_reason]);
      // Room for the email and one channel: these are raised, so none of them leaves.
      const { attempt_at: _, acknowledged_at: _ack, tries: _tries, ...one } = backlog(0)[0] as (typeof rows)[number];
      const rows: CaseNoticeOutbox["rows"] = upTo(OUTBOX_MARK - 2, (i) => ({
        ...one,
        id: idOf(i),
        case_id: idOf(i),
        committed_at: at(-1000),
        state: "withheld",
        withheld_reason: "delivery_gate",
      }));
      w.fill({ rows });
      await (await w.stage()).commit();
      if (how === "no longer signed") {
        // The first turn writes the marker and finds no route, so the alert waits until its channel is gone.
        const lost = () => Promise.reject(new Error("EAI_AGAIN"));
        await w.sweep(gated, true, undefined, { slack: slackTo(posts, { urls, resolve: lost }) });
        expect(settledRows().at(-1)).toEqual(["C-00000000", "pending", "ownership"]);
        const later = slackTo(posts, { urls });
        await w.sweep(gated, true, undefined, { slack: { ...later, signed: (later.signed ?? []).slice(1) } });
      } else await w.sweep(gated, true, undefined, { slack: slackTo(posts, { urls, resolve: inside }) });
      expect(settledRows()).toEqual([
        [undefined, "withheld", "delivery_gate"],
        ["C-00000000", "withheld", "target"],
      ]);
      expect(sentSetOf(w.bucket.getJson(w.legacy()))?.has(`${SHA_A}|under_attack|${since}`)).toBe(true);
      expect(w.outbox().checked).toMatchObject([{ processed: false }]);
      expect(own().every((r) => r.tries === undefined)).toBe(true);

      w.fill({ ...w.outbox(), rows: own() });
      for (let i = 0; i < 2; i++) await w.sweep(gated, true, undefined, { slack: slackTo(posts, { urls }) });
      expect(posts).toHaveLength(1);
      expect(settledRows().at(-1)).toEqual(["C-00000001", "provider_accepted", undefined]);
      expect(w.outbox().checked.every((r) => r.processed)).toBe(true);
    },
  );

  it("notes no marker for a refused address while another row of the alert still proves it", async () => {
    const w = world();
    await (await w.stage()).commit();
    const inside = () => Promise.resolve([{ address: "10.0.0.1", family: 4 as const }]);
    await w.sweep(w.mail, true, undefined, { slack: slackTo([], { urls: [HOOK, HOOK_2], resolve: inside }) });
    expect(w.rows().map((r) => r.withheld_reason)).toEqual([undefined, "target", "target"]);
    expect(w.outbox().blind_ended ?? []).toEqual([]);
  });

  it.each(["the fixed alert", "nothing"])(
    "keeps a refused alert on record while it is raised, when its email took %s and the record needs room",
    async (taken) => {
      const w = world();
      const now = () => epoch + 5_000;
      const refused = async () =>
        caseNoticeSignals(await w.status(), now(), "111122223333" as never)
          .map((s) => s.subject)
          .filter((s) => s?.endsWith(".refused"));
      const gate: MailSendDeps["gate"] = (m, kind) =>
        taken === "nothing" ? { ok: false, codes: ["URL_IN_TEXT"] } : realGate(m, kind);
      await (await refusedCase(w)).commit();
      await w.sweep({ ...w.mail, gate });
      expect(await refused()).toEqual(["case_alert.email.refused"]);
      // Alerts that wait on channels fill the record past its mark, and none of them can leave.
      const o = w.outbox();
      const waiting = backlog(2209, "failed");
      w.fill({ ...o, rows: [...o.rows.map((r) => ({ ...r, committed_at: at(-20 * DAY_MS) })), ...waiting] });
      expect(w.rows()).toHaveLength(2211);
      expect(outboxBytes(w.outbox())).toBeGreaterThan(3 * 1024 * 1024);
      await (
        await w.stage("log", { candidates: [], closed: [{ case_id: SHA_A, at: detected_at }] }, { status: "closed" })
      ).commit();
      await (await w.stage("full", {}, { case_id: SHA_B })).commit();
      const onFailedFirst = vi.fn();
      const down: MailSendDeps = { ...w.mail, publish: () => Promise.reject(new Error("throttled")) };
      await w.sweep(down, true, undefined, { onFailedFirst });
      expect(onFailedFirst).toHaveBeenCalledOnce();
      expect(await refused()).toEqual(["case_alert.email.refused"]);
      w.advance(5_000);
      await w.sweep(w.mail, true, undefined, { retryFailedSince: epoch });
      expect(await refused()).toEqual(["case_alert.email.refused"]);
      // A day later nothing raises it, and it leaves like any other settled alert.
      w.advance(DAY_MS);
      await w.sweep();
      expect(w.rows().some((r) => r.case_id === SHA_A)).toBe(false);
      expect(w.outbox().blind_ended ?? []).toEqual([{ case_id: SHA_A, at: detected_at }]);
    },
  );

  it("emails a new case when raised alerts fill the record, and keeps the newest one of each signal", async () => {
    const w = world();
    const [email] = backlog(0);
    if (email === undefined) throw new Error("no email in the fixture");
    const { attempt_at: _, acknowledged_at: _ack, tries: _tries, ...row } = email;
    const rows = upTo(5000, (i) => ({
      ...row,
      id: idOf(i),
      episode: idOf(i),
      case_id: idOf(i),
      committed_at: at(-60_000 + i),
      state: "withheld" as const,
      withheld_reason: "delivery_gate" as const,
      tries: [{ at: at(-60_000 + i), outcome: "provider_accepted" as const }],
    }));
    w.fill({ rows, closed: rows.map((r) => ({ case_id: r.case_id, at: at(-1000) })) });
    await (await w.stage()).commit();
    await w.sweep();
    expect(w.seen).toHaveLength(1);
    expect(w.rows().length).toBeLessThan(5000);
    expect(w.rows().some((r) => r.case_id === idOf(4999))).toBe(true);
    const status = await w.status();
    expect(caseNoticeSignals(status, epoch, "111122223333" as never).map((s) => s.subject)).toContain(
      "case_alert.email.refused",
    );
  });

  it("raises a record that is out of room by any of its limits, and not one that only holds history", async () => {
    const w = world();
    const ends = upTo(5000, (i) => ({ case_id: idOf(i), at: at(-DAY_MS) }));
    w.fill({ blind_ended: ends });
    expect(await full(w)).toBe(true);
    const rows = backlog(4800, "provider_accepted", 1);
    w.fill({ rows });
    expect(JSON.stringify(w.outbox()).length).toBeGreaterThan(3.5 * 1024 * 1024);
    expect(await full(w)).toBe(true);
    const run_id = ulid(epoch - 5000, new Uint8Array(10));
    const ref = { profile: "full" as const, run_id, checked_at: at(0), processed: false, inspected: true as const };
    const refused = { ...ref, affected: [SHA_A], applied: [] };
    w.fill({ rows: backlog(2300), checked: [refused], discovery: "partial", catalogued: false });
    expect(await full(w)).toBe(true);
    // The same run while the listing is still in progress, with nothing refused.
    w.fill({ rows: backlog(2300), checked: [refused], discovery: "partial" });
    expect(await full(w)).toBe(false);
    // A run whose proof is not readable yet, and a listing in progress, are not a lack of room.
    w.fill({ rows: backlog(2300), checked: [{ ...ref, affected: [SHA_A] }], discovery: "partial", catalogued: false });
    expect(await full(w)).toBe(false);
    w.fill({ rows: backlog(20), checked: [refused], discovery: "partial", catalogued: false });
    expect(await full(w)).toBe(false);
    // The last sweep refused nothing for want of room: the run waits on an earlier one or on channels not read.
    w.fill({ rows: backlog(2300), checked: [refused] });
    expect(await full(w)).toBe(false);
  });

  it("leaves records the first public release reads, and its reader repeats no alert for an open case", async () => {
    const w = world();
    const old = at(-40 * DAY_MS);
    w.fill({ closed: upTo(5000, (i) => ({ case_id: idOf(i), at: at(-39 * DAY_MS) })) });
    w.bucket.putJson(w.legacy(), { v: 1, sent: upTo(2499, (i) => [page(idOf(i), old), close(idOf(i), old)]).flat() });
    w.bucket.putJson(w.legacy("log"), { v: 1, sent: [page(SHA_B, old)] });
    await (await w.stage()).commit();
    await w.sweep();
    CaseNoticeOutbox.parse(w.bucket.getJson(w.key));
    const ledgers = (["full", "log"] as const).map((p) => CaseNoticeLedger.parse(w.bucket.getJson(w.legacy(p))));
    const sent = new Set(ledgers.flatMap((l) => l.sent.map((e) => e.key)));
    const open = [SHA_A, SHA_B].map((case_id) => ({
      case_id,
      kind: "under_attack" as const,
      since: at(60_000),
      severity: "critical" as const,
      at: detected_at,
      dark: [],
    }));
    expect(dueCaseNotices(open, sent).due).toEqual([]);
  });
});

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
    expect(waiting).toContain("1 of 8 tries failed, next try at the first scan after");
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
      "Accepted means the mail service, Slack or your webhook took the alert. For email, ask the recipient to check their inbox.",
    );
  });

  it("tries a failed alert once more in the same run when asked, and leaves one with two tries waiting", async () => {
    const w = world();
    await (await w.stage()).commit();
    const down: MailSendDeps = { ...w.mail, publish: () => Promise.reject(new Error("throttled")) };
    const onFailedFirst = vi.fn();
    await w.sweep(down, true, undefined, { onFailedFirst });
    expect(onFailedFirst).toHaveBeenCalledTimes(1);
    w.advance(5_000);
    // An ordinary sweep still waits a minute, and a failure from before the instant is not this run's.
    await w.sweep();
    await w.sweep(w.mail, true, undefined, { retryFailedSince: epoch + 1 });
    expect(w.seen).toEqual([]);
    await w.sweep(down, true, undefined, { retryFailedSince: epoch, onFailedFirst });
    expect(onFailedFirst).toHaveBeenCalledTimes(1);
    expect(w.rows()[0]?.tries).toHaveLength(2);
    w.advance(5_000);
    await w.sweep(w.mail, true, undefined, { retryFailedSince: epoch });
    expect(w.seen).toEqual([]);

    const again = world();
    await (await again.stage()).commit();
    await again.sweep({ ...again.mail, publish: down.publish });
    again.advance(5_000);
    await again.sweep(again.mail, true, undefined, { retryFailedSince: epoch });
    expect(again.seen).toHaveLength(1);
    expect(again.rows()[0]).toMatchObject({
      state: "provider_accepted",
      tries: [{ outcome: "send_failed" }, { outcome: "provider_accepted" }],
    });
  });

  // Holds a sweep where it reads the run's sealed list, after it has chosen its rows and before it reserves one.
  const holdAtProof = (w: ReturnType<typeof world>, run_id: string) => {
    const { getObjectsList } = StateStore.prototype;
    let release!: () => void;
    let arrived!: () => void;
    const open = new Promise<void>((r) => {
      release = r;
    });
    const waiting = new Promise<void>((r) => {
      arrived = r;
    });
    let held = false;
    const spy = vi.spyOn(StateStore.prototype, "getObjectsList").mockImplementation(async function (
      this: StateStore,
      ...args
    ) {
      if (!held && args[0] === run_id) {
        held = true;
        arrived();
        await open;
      }
      return getObjectsList.apply(this, args);
    });
    return { waiting, release, restore: () => spy.mockRestore(), rows: w.rows };
  };

  it("makes one immediate retry when two sweeps chose the same failed alert", async () => {
    const w = world();
    const staged = await w.stage();
    await staged.commit();
    const offsets: number[] = [];
    let time = 0;
    const down: MailSendDeps = {
      ...w.mail,
      publish: () => {
        offsets.push(time);
        return Promise.reject(new Error("throttled"));
      },
    };
    await w.sweep(down);
    time = 5_000;
    w.advance(time);
    const quick = { retryFailedSince: epoch };
    const gate = holdAtProof(w, staged.run_id);
    const late = w.sweep(down, true, undefined, quick);
    await gate.waiting;
    await w.sweep(down, true, undefined, quick);
    const settled = w.rows()[0];
    gate.release();
    await late;
    gate.restore();
    expect(offsets).toEqual([0, 5_000]);
    expect(w.rows()).toEqual([settled]);
    expect(settled).toMatchObject({ state: "pending", retry_after: at(5_000 + (CASE_NOTICE_RETRY_WAITS_MS[1] ?? 0)) });
  });

  it("counts a first failure once when two sweeps chose the same new alert", async () => {
    const w = world();
    const staged = await w.stage();
    await staged.commit();
    // The run is on record and read, but its alert is not tried yet.
    await w.sweep(w.mail, true, undefined, { until: epoch });
    expect(w.rows()).toMatchObject([{ state: "pending" }]);
    let requests = 0;
    const down: MailSendDeps = {
      ...w.mail,
      publish: () => {
        requests++;
        return Promise.reject(new Error("throttled"));
      },
    };
    const onFailedFirst = vi.fn();
    const gate = holdAtProof(w, staged.run_id);
    const late = w.sweep(down, true, undefined, { onFailedFirst });
    await gate.waiting;
    await w.sweep(down, true, undefined, { onFailedFirst });
    gate.release();
    await late;
    gate.restore();
    expect(requests).toBe(1);
    expect(onFailedFirst).toHaveBeenCalledTimes(1);
    expect(w.rows()[0]?.tries).toHaveLength(1);
  });

  it.each(["deadline", "ownership", "marker"] as const)(
    "keeps the wait of a failed alert whose immediate retry started no request (%s)",
    async (why) => {
      const w = world();
      await (await w.stage()).commit();
      await w.sweep({ ...w.mail, publish: () => Promise.reject(new Error("throttled")) });
      const [failed] = w.rows();
      const retry_after = at(CASE_NOTICE_RETRY_WAITS_MS[0] ?? 0);
      expect(failed).toMatchObject({ state: "pending", retry_after });
      w.advance(5_000);
      let legacyReads = 0;
      if (why === "marker")
        w.bucket.failGet = (k) => (k === w.legacy() && ++legacyReads > 2 ? new Error("marker unread") : null);
      const sweep = w.sweep(w.mail, true, undefined, {
        retryFailedSince: epoch,
        until: epoch + 8_000,
        stillOwned: () => {
          if (why === "deadline") w.advance(2_300);
          return Promise.resolve(why !== "ownership");
        },
      });
      if (why === "deadline") await sweep;
      else await expect(sweep).rejects.toThrow();
      w.bucket.failGet = () => null;
      expect(w.rows()).toMatchObject([{ state: "pending", retry_after, tries: failed?.tries }]);
      await w.sweep();
      expect(w.seen).toEqual([]);
      w.advance(CASE_NOTICE_RETRY_WAITS_MS[0] ?? 0);
      await w.sweep();
      expect(w.seen).toHaveLength(1);
    },
  );

  it("reports a failed first try although another alert's marker then cannot be written", async () => {
    const w = world();
    for (const id of [SHA_A, SHA_B]) await (await w.stage("full", {}, { case_id: id })).commit();
    const onFailedFirst = vi.fn();
    const down: MailSendDeps = {
      ...w.mail,
      publish: () => {
        w.bucket.failPut = (k) => (k === w.legacy() ? new Error("marker refused") : null);
        return Promise.reject(new Error("throttled"));
      },
    };
    await expect(w.sweep(down, true, undefined, { onFailedFirst })).rejects.toThrow("PutObject failed");
    expect(onFailedFirst).toHaveBeenCalledTimes(1);
    expect(w.rows()).toMatchObject([{ tries: [{ outcome: "send_failed" }] }, { bridge_held: true }]);
    w.bucket.failPut = () => null;
    w.advance(5_000);
    await w.sweep(w.mail, true, undefined, { retryFailedSince: epoch });
    expect(w.seen).toHaveLength(1);
    expect(w.rows().map((r) => r.state)).toEqual(expect.arrayContaining(["provider_accepted", "pending"]));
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

  it("holds a reopened attack until its close is listed, although an earlier listing reached the end", async () => {
    const w = world();
    await (await w.stage()).commit();
    await w.sweep();
    expect(w.seen).toHaveLength(1);
    expect(w.outbox()).toMatchObject({ discovery: "complete", catalogued: true });
    w.bucket.pageSize = 1;
    // The listing finds these first.
    for (const id of ["1", "2"]) await (await w.stage("log", {}, { case_id: id.repeat(64) })).commit();
    w.advance(10_000);
    const ended = { candidates: [], closed: [{ case_id: SHA_A, at: at(9_000) }] };
    const shut = await w.stage("log", ended, { status: "closed" });
    await shut.commit();
    w.advance(10_000);
    const reopen = await w.stage();
    await reopen.commit();
    const run = () => w.outbox().checked.find((r) => r.run_id === reopen.run_id);
    await w.sweep(w.mail, true, undefined, { current: { profile: "full", run_id: reopen.run_id } });
    expect(w.outbox().checked.some((r) => r.run_id === shut.run_id)).toBe(false);
    expect(w.outbox().discovery).toBe("partial");
    expect(run()).toMatchObject({ processed: false });
    for (let i = 0; i < 4; i++) await w.sweep();
    expect(w.outbox().discovery).toBe("complete");
    expect(run()).toMatchObject({ processed: true });
    expect(w.rows().filter((r) => r.case_id === SHA_A)).toMatchObject([
      { state: "provider_accepted" },
      { source_run_id: reopen.run_id, state: "provider_accepted", boundary: at(9_000) },
    ]);
    expect(w.seen).toHaveLength(4);
  });

  it.each([true, false])(
    "finds alerts written behind an unfinished listing that goes on a day later (start on record: %s)",
    async (started) => {
      const w = world();
      w.bucket.pageSize = 2;
      const late = ulid(epoch - 4000, new Uint8Array(10));
      if (started) await w.start("full", late);
      const others = upTo(5, (i) => idOf(100 + i));
      for (const case_id of others) await (await w.stage("full", {}, { case_id })).commit();
      await w.sweep(w.mail, true, 3_600_000);
      expect(w.outbox().discovery).toBe("partial");
      // The late run writes its alerts now, and no sweep goes through for more than a day.
      await (await w.stage("full", {}, {}, late)).commit();
      w.advance(DAY_MS + 3_600_000);
      for (let i = 0; i < 6; i++) await w.sweep(w.mail, true, 3_600_000);
      expect(w.rows().map((r) => r.case_id)).toEqual(expect.arrayContaining([SHA_A, ...others]));
      expect(w.seen).toHaveLength(6);
      expect(w.outbox().discovery).toBe("complete");
      expect(w.outbox().checked.every((r) => r.processed)).toBe(true);
    },
  );

  it("lists again from the start when an earlier release left its place in an unfinished listing", async () => {
    const w = world();
    const late = await w.stage("full", {}, {}, ulid(epoch - 4000, new Uint8Array(10)));
    const seen = await w.stage("full", {}, { case_id: SHA_B });
    for (const run of [late, seen]) await run.commit();
    const checked = [{ profile: "full" as const, run_id: seen.run_id, checked_at: at(0), processed: true }];
    w.fill({ checked, catalogued: true, discovery: "partial", cursors: { full: seen.run_id } });
    w.advance(2 * DAY_MS);
    await w.sweep();
    expect(w.rows()).toMatchObject([{ source_run_id: late.run_id, state: "provider_accepted" }]);
  });

  it("keeps a run past its time on record until a listing shows that it wrote no alerts", async () => {
    const w = world();
    const older = ulid(epoch - 4000, new Uint8Array(10));
    await w.start("log", older);
    await (await w.stage()).commit();
    await w.sweep(w.mail, true, 3_600_000);
    expect(w.rows()).toEqual([]);
    w.advance(2 * 3_600_000);
    const { listKeys } = StateStore.prototype;
    const list = vi.spyOn(StateStore.prototype, "listKeys").mockImplementation(async function (
      this: StateStore,
      ...args
    ) {
      if (args[0] === stateKeys.caseNoticeIntents(this.withProfile("log").scope)) throw new Error("listing failed");
      return await listKeys.apply(this, args);
    });
    await w.sweep(w.mail, true, 3_600_000);
    list.mockRestore();
    const held = () => w.outbox().checked.filter((r) => r.run_id === older);
    expect(held()).toMatchObject([{ started_only: true }]);
    await w.sweep(w.mail, true, 3_600_000);
    expect(held()).toEqual([]);
    expect(w.seen).toHaveLength(1);
  });

  it("adds a run's alerts although another sweep moved the listing on at the same time", async () => {
    const w = world();
    await w.sweep();
    await (await w.stage()).commit();
    const { listKeys } = StateStore.prototype;
    let raced = false;
    const list = vi.spyOn(StateStore.prototype, "listKeys").mockImplementation(async function (
      this: StateStore,
      ...args
    ) {
      const found = await listKeys.apply(this, args);
      if (!raced) {
        raced = true;
        w.advance(1000);
        await w.sweep(w.mail, false);
      }
      return found;
    });
    await w.sweep();
    list.mockRestore();
    expect(w.seen).toHaveLength(1);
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

  it.each([
    ["answers no once", () => Promise.resolve(false)],
    ["cannot be read once", () => Promise.reject(new Error("DescribeTasks throttled"))],
  ])("sends one email and one Slack post after an ownership re-check that %s", async (_, blip) => {
    const w = world();
    await (await w.stage()).commit();
    const posts: string[] = [];
    let proofs = 0;
    const more = { slack: slackTo(posts), stillOwned: () => (++proofs === 1 ? blip() : Promise.resolve(true)) };
    await expect(w.sweep(w.mail, true, undefined, more)).rejects.toThrow(CaseNoticeWriterUnproved);
    expect([w.seen, posts]).toEqual([[], []]);
    expect(w.rows().map((r) => [r.state, r.attempt_at, r.tries])).toEqual([
      ["pending", undefined, undefined],
      ["pending", undefined, undefined],
    ]);
    expect(await w.status()).toMatchObject({ pending: 2, withheld: 0, writerHeld: true });
    // The rollback marker is already written, and it is this outbox's own.
    expect(sentSetOf(w.bucket.getJson(w.legacy()))?.has(`${SHA_A}|under_attack|${since}`)).toBe(true);
    for (let i = 0; i < 3; i++) await w.sweep(w.mail, true, undefined, more);
    expect([w.seen.length, posts.length]).toEqual([1, 1]);
    expect(w.rows().map((r) => [r.state, r.withheld_reason, r.tries?.length])).toEqual([
      ["provider_accepted", undefined, 1],
      ["provider_accepted", undefined, 1],
    ]);
  });

  it("keeps a notice waiting over several failed re-checks, then sends it once", async () => {
    const w = world();
    await (await w.stage()).commit();
    const no = { stillOwned: () => Promise.resolve(false) };
    for (let i = 0; i < 3; i++)
      await expect(w.sweep(w.mail, true, undefined, no)).rejects.toThrow(CaseNoticeWriterUnproved);
    expect(w.seen).toEqual([]);
    await w.sweep();
    await w.sweep();
    expect(w.seen).toHaveLength(1);
  });

  it("sends after a marker write whose outcome was unknown, and still honors another sender's marker", async () => {
    const w = world();
    await (await w.stage()).commit();
    // The marker lands, its answer is lost, and it cannot be read back.
    let lost = false;
    w.bucket.failGet = (key) => (lost && key === w.legacy() ? new Error("read back lost") : null);
    const { putBytesConditional } = StateStore.prototype;
    const put = vi.spyOn(StateStore.prototype, "putBytesConditional").mockImplementation(async function (
      this: StateStore,
      ...args
    ) {
      const written = await putBytesConditional.apply(this, args);
      if (args[0] !== w.legacy()) return written;
      lost = true;
      throw new Error("answer lost");
    });
    await expect(w.sweep()).rejects.toThrow("answer lost");
    expect(w.rows()).toMatchObject([{ state: "pending", bridge_held: true }]);
    lost = false;
    put.mockRestore();
    await w.sweep();
    expect(w.seen).toHaveLength(1);

    // A predecessor's marker that appears between the sweep's first read and the reservation is not ours.
    const v = world();
    await (await v.stage()).commit();
    const unproved = { stillOwned: () => Promise.resolve(false) };
    const gate: MailSendDeps["gate"] = (m) => {
      v.bucket.putJson(v.legacy("log"), { v: 1, sent: [{ key: `${SHA_A}|under_attack|${since}`, since }] });
      return { ok: true, mail: m };
    };
    await expect(v.sweep({ ...v.mail, gate }, true, undefined, unproved)).rejects.toThrow(CaseNoticeWriterUnproved);
    expect(v.rows()).toMatchObject([{ state: "pending" }]);
    await v.sweep();
    expect(v.rows()).toMatchObject([{ state: "withheld", withheld_reason: "legacy" }]);
    expect(v.seen).toEqual([]);
  });

  it("leaves Slack alerts past the time budget pending, and sends each exactly once on the next sweeps", async () => {
    const w = world();
    for (let i = 0; i < 5; i++) await (await w.stage("full", {}, { case_id: i.toString(16).repeat(64) })).commit();
    const posts: string[] = [];
    const slack = slackTo(posts, { onPost: () => w.advance(3000) });
    // Slow ownership proofs and email do not eat Slack's time.
    const stillOwned = () => {
      w.advance(1200);
      return Promise.resolve(true);
    };
    const more = { slack, stillOwned };
    await w.sweep(w.mail, true, undefined, more);
    expect(w.seen).toHaveLength(5);
    expect(posts).toHaveLength(3);
    const left = w.rows().filter((r) => r.state !== "provider_accepted");
    expect(left.map((r) => [r.state, r.tries, r.target?.channel_id])).toEqual([
      ["pending", undefined, "C-00000000"],
      ["pending", undefined, "C-00000000"],
    ]);
    expect(await w.status()).toMatchObject({ pending: 2, withheld: 0, failed: 0, writerHeld: false });
    await w.sweep(w.mail, true, undefined, more);
    await w.sweep(w.mail, true, undefined, more);
    expect(w.rows().every((r) => r.state === "provider_accepted")).toBe(true);
    expect([w.seen.length, posts.length, new Set(posts).size]).toEqual([5, 5, 5]);
  });

  it("keeps a Slack alert pending while its route is not found, and withholds it only for a refused address", async () => {
    const w = world();
    await (await w.stage()).commit();
    const noMail = { ...w.mail, publish: null };
    const posts: string[] = [];
    const down = slackTo(posts, { resolve: () => Promise.reject(new Error("EAI_AGAIN")), urls: [HOOK, HOOK_2] });
    await w.sweep(noMail, true, undefined, { slack: down });
    await w.sweep(noMail, true, undefined, { slack: down });
    const slackRows = () => w.rows().filter((r) => r.target !== undefined);
    expect(slackRows().map((r) => [r.state, r.tries])).toEqual([
      ["pending", undefined],
      ["pending", undefined],
    ]);
    await w.sweep(w.mail, true, undefined, { slack: slackTo(posts, { urls: [HOOK, HOOK_2] }) });
    expect(posts).toHaveLength(2);
    expect(w.seen).toHaveLength(1);

    const v = world();
    await (await v.stage()).commit();
    const inside = slackTo(posts, { resolve: () => Promise.resolve([{ address: "10.0.0.1", family: 4 as const }]) });
    await v.sweep({ ...v.mail, publish: null }, true, undefined, { slack: inside });
    expect(v.rows().find((r) => r.target !== undefined)).toMatchObject({
      state: "withheld",
      withheld_reason: "target",
    });
    // The refused channel does not take the email with it.
    await v.sweep(v.mail, true, undefined, { slack: inside });
    expect(v.seen).toHaveLength(1);
    expect(posts).toHaveLength(2);
  });

  // Twelve cases a Slack channel was told of while no channel answered, so each waits on Slack alone.
  async function slackBacklog(w: ReturnType<typeof world>, urls: string[]) {
    for (let i = 0; i < 12; i++) await (await w.stage("full", {}, { case_id: i.toString(16).repeat(64) })).commit();
    const down = slackTo([], { urls, resolve: () => Promise.reject(new Error("EAI_AGAIN")) });
    for (let i = 0; i < 8; i++) await w.sweep(w.mail, true, undefined, { slack: down });
    expect(w.seen).toHaveLength(12);
    expect(w.rows().filter((r) => r.state === "pending" && r.target !== undefined)).toHaveLength(12 * urls.length);
    w.seen.length = 0;
  }

  it("emails a new attack on the first sweep behind twelve waiting Slack alerts", async () => {
    const w = world();
    await slackBacklog(w, [HOOK]);
    await (await w.stage("full", {}, { case_id: "f".repeat(64) })).commit();
    const posts: string[] = [];
    const order: string[] = [];
    const mail: MailSendDeps = {
      ...w.mail,
      publish: (subject, text) => {
        order.push("email");
        return w.mail.publish?.(subject, text) ?? Promise.resolve();
      },
    };
    const slack = slackTo(posts, { onPost: () => void order.push("slack") });
    await w.sweep(mail, true, undefined, { slack });
    expect(w.seen).toHaveLength(1);
    expect(order[0]).toBe("email");
    expect(posts).toHaveLength(10);
  });

  it("posts to a healthy Slack channel on the first sweep while another channel hangs or refuses", async () => {
    for (const hang of [SLACK_NOTICE_BUDGET_MS, 5_000, 0]) {
      const w = world();
      await slackBacklog(w, [HOOK, HOOK_2]);
      const posts: string[] = [];
      let tries = 0;
      const onPost = (url: string) => {
        if (url !== HOOK) return;
        tries++;
        w.advance(hang);
        throw new Error("timed out");
      };
      const slack = slackTo(posts, { urls: [HOOK, HOOK_2], onPost });
      const accepted = () =>
        w.rows().filter((r) => r.target?.channel_id === "C-00000001" && r.state === "provider_accepted").length;
      await w.sweep(w.mail, true, undefined, { slack });
      // The dead channel had one try. The healthy one had the rest of the sweep.
      expect([tries, accepted()]).toEqual([1, 9]);
      await w.sweep(w.mail, true, undefined, { slack });
      expect([posts.length, accepted()]).toEqual([12, 12]);
    }
  });

  it("keeps a healthy Slack channel's share when the two channels after it hang", async () => {
    const w = world();
    const urls = [HOOK, HOOK_2, `${HOOK.slice(0, -2)}zz`];
    await slackBacklog(w, urls);
    const posts: string[] = [];
    const onPost = (url: string, timeoutMs: number) => {
      w.advance(url === HOOK ? 100 : timeoutMs);
      if (url !== HOOK) throw new Error("timed out");
    };
    await w.sweep(w.mail, true, undefined, { slack: slackTo(posts, { urls, onPost }) });
    // Ten turns, of which each dead channel had one.
    expect(posts).toHaveLength(8);
  });

  it("starts no Slack post with less time than an answer needs, and spends no try on it", async () => {
    const w = world();
    await slackBacklog(w, [HOOK]);
    const posts: string[] = [];
    const onPost = (_: string, timeoutMs: number) => {
      w.advance(Math.min(1_200, timeoutMs));
      if (timeoutMs < 1_200) throw new Error("timed out");
    };
    await w.sweep(w.mail, true, undefined, { slack: slackTo(posts, { onPost }) });
    expect(posts).toHaveLength(6);
    expect(w.rows().filter((r) => r.state === "pending" && r.tries !== undefined)).toEqual([]);
  });

  it("spends no turn on signed Slack channels whose address is not staged", async () => {
    const w = world();
    const urls = Array.from({ length: 5 }, (_, i) => `${HOOK.slice(0, -1)}${i}`);
    await slackBacklog(w, urls);
    const posts: string[] = [];
    const slack = slackTo(posts, { urls });
    await w.sweep(w.mail, true, undefined, { slack: { ...slack, staged: slack.staged.slice(-1) } });
    expect(posts).toHaveLength(10);
    expect(w.rows().filter((r) => r.state === "withheld")).toEqual([]);
  });

  it("gives every signed Slack channel its turn when more wait than one sweep can post to", async () => {
    const w = world();
    const urls = Array.from({ length: 12 }, (_, i) => `${HOOK.slice(0, -2)}${String(i).padStart(2, "0")}`);
    for (const id of [SHA_A, SHA_B]) await (await w.stage("full", {}, { case_id: id })).commit();
    const posts: string[] = [];
    const onPost = (url: string) => {
      if (url !== urls[11]) throw new Error("connection refused");
    };
    const slack = slackTo(posts, { urls, onPost });
    await w.sweep(w.mail, true, undefined, { slack });
    expect(posts).toEqual([]);
    // The refused channels are due again, and still do not go before the two that have had no turn.
    w.advance(CASE_NOTICE_RETRY_WAITS_MS[0] ?? 0);
    await w.sweep(w.mail, true, undefined, { slack });
    expect(posts.length).toBeGreaterThan(0);
  });

  it("emails a close and a reopened attack while the signed channels cannot be read", async () => {
    const w = world();
    const posts: string[] = [];
    const more = { slack: { ...slackTo(posts), signed: null } };
    await (await w.stage()).commit();
    await w.sweep(w.mail, true, undefined, more);
    expect(w.seen).toHaveLength(1);
    w.advance(10_000);
    const ended = { candidates: [], closed: [{ case_id: SHA_A, at: at(9_000) }] };
    await (await w.stage("log", ended, { status: "closed" })).commit();
    await w.sweep(w.mail, true, undefined, more);
    expect(w.outbox().closed).toEqual([{ case_id: SHA_A, at: at(9_000) }]);
    w.advance(10_000);
    await (await w.stage()).commit();
    await w.sweep(w.mail, true, undefined, more);
    expect(w.seen).toHaveLength(2);
    // The channels hear of the attack that is still open, once they can be read.
    await w.sweep(w.mail, true, undefined, { slack: slackTo(posts) });
    expect([w.seen.length, posts.length]).toEqual([2, 1]);
    expect(w.outbox().checked.every((r) => r.processed)).toBe(true);
  });

  it("ends a send in flight and starts no other once its signal aborts", async () => {
    const w = world();
    for (const id of [SHA_A, SHA_B]) await (await w.stage("full", {}, { case_id: id })).commit();
    const stop = new AbortController();
    const posts: string[] = [];
    let started = 0;
    const hangs: MailSendDeps = {
      ...w.mail,
      publish: () => {
        started++;
        setTimeout(() => stop.abort(), 20);
        return new Promise<never>(() => undefined);
      },
    };
    await w.sweep(hangs, true, undefined, { slack: slackTo(posts), signal: stop.signal });
    expect([started, posts.length]).toEqual([1, 0]);
    // The try in flight is on record, and every other alert waits untouched.
    expect(w.rows().map((r) => [r.state, r.tries?.map((t) => t.outcome)])).toEqual(
      expect.arrayContaining([["pending", ["send_failed"]]]),
    );
    expect(w.rows().filter((r) => r.state === "pending" && r.tries === undefined)).toHaveLength(3);
  });

  it("hands its signal to a Slack post and to a webhook", async () => {
    const w = world();
    await (await w.stage()).commit();
    const { signal } = new AbortController();
    const given: (AbortSignal | undefined)[] = [];
    const slack = slackTo([]);
    const url = "https://hooks.example.com/alarms";
    const fp = slackWebhookFingerprint(url);
    await w.sweep(w.mail, true, undefined, {
      signal,
      slack: {
        ...slack,
        signed: [...(slack.signed ?? []), { channel_id: "C-0000000d", fp }],
        deps: {
          ...slack.deps,
          transport: (r) => {
            given.push(r.signal);
            return Promise.resolve({ status: 200 });
          },
        },
        hooks: {
          targets: [{ target_id: "C-0000000d", url, format: "json" }],
          send: (_target, _entry, _draft, _fixed, _deadline, s) => {
            given.push(s);
            return Promise.reject(new Error("refused"));
          },
        },
      },
    });
    expect(given).toEqual([signal, signal]);
  });

  it("starts nothing after its time is up, and gives a post no more than is left", async () => {
    const w = world();
    for (const id of [SHA_A, SHA_B]) await (await w.stage("full", {}, { case_id: id })).commit();
    const posts: string[] = [];
    const given: number[] = [];
    const slack = slackTo(posts, {
      onPost: (_, timeoutMs) => {
        given.push(timeoutMs);
        w.advance(2_500);
      },
    });
    await w.sweep(w.mail, true, undefined, { slack, until: epoch + 3_000 });
    expect([w.seen.length, posts.length]).toEqual([2, 1]);
    expect(Math.max(...given)).toBeLessThanOrEqual(3_000);
    expect(
      w
        .rows()
        .filter((r) => r.state === "pending")
        .map((r) => r.tries),
    ).toEqual([undefined]);

    const late = world();
    await (await late.stage()).commit();
    await late.sweep(late.mail, true, undefined, { until: epoch + 500 });
    expect(late.seen).toEqual([]);
    expect(late.rows()).toMatchObject([{ state: "pending" }]);
  });

  it("does not let an address lookup that never answers hold the other channels", async () => {
    const w = world();
    await (await w.stage()).commit();
    const posts: string[] = [];
    let lookups = 0;
    const resolve = () =>
      ++lookups === 1
        ? new Promise<never>(() => undefined)
        : Promise.resolve([{ address: "3.3.3.3", family: 4 as const }]);
    const slack = { ...slackTo(posts, { urls: [HOOK, HOOK_2], resolve }), budgetMs: 100 };
    await w.sweep(w.mail, true, undefined, { slack });
    expect(posts).toHaveLength(1);
    expect(w.rows().map((r) => [r.state, r.tries?.length])).toEqual([
      ["provider_accepted", 1],
      ["provider_accepted", 1],
      ["pending", undefined],
    ]);
  });

  it.each(["not attempted", "unproved", "bridge held"] as const)(
    "keeps the marker's ownership when one sweep refuses a Slack address and then puts the next channel back (%s)",
    async (second) => {
      const w = world();
      await (await w.stage()).commit();
      const posts: string[] = [];
      // The mail gate withholds the email, so the second channel is the notice's last waiting destination.
      const mail: MailSendDeps = { ...w.mail, gate: () => ({ ok: false, codes: ["URL_IN_TEXT"] }) };
      let lookups = 0;
      const resolve = () =>
        ++lookups === 1
          ? Promise.resolve([{ address: "10.0.0.1", family: 4 as const }])
          : Promise.reject(new Error("EAI_AGAIN"));
      let proofs = 0;
      const stillOwned = () => {
        if (second === "bridge held") w.bucket.failGet = (k) => (k === w.legacy() ? new Error("marker unread") : null);
        return Promise.resolve(++proofs === 1 || second !== "unproved");
      };
      const urls = [HOOK, HOOK_2];
      const sweep = w.sweep(mail, true, undefined, { slack: slackTo(posts, { urls, resolve }), stillOwned });
      if (second === "not attempted") await sweep;
      else await expect(sweep).rejects.toThrow();
      expect(w.rows().map((r) => [r.target?.channel_id, r.state, r.withheld_reason])).toEqual([
        [undefined, "withheld", "delivery_gate"],
        ["C-00000000", "withheld", "target"],
        ["C-00000001", "pending", "ownership"],
      ]);
      w.bucket.failGet = () => null;
      await w.sweep(mail, true, undefined, { slack: slackTo(posts, { urls }) });
      expect(posts).toHaveLength(1);
      expect(w.rows().at(-1)).toMatchObject({ state: "provider_accepted", target: { channel_id: "C-00000001" } });
    },
  );

  it("sends a fixed alert by email and Slack when the check refuses the details", async () => {
    const w = world();
    await (await refusedCase(w)).commit();
    const posts: string[] = [];
    const more = { slack: slackTo(posts) };
    const gated = { ...w.mail, gate: realGate };
    await w.sweep(gated, true, undefined, more);
    await w.sweep(gated, true, undefined, more);
    expect([w.seen.length, posts.length]).toEqual([1, 1]);
    const reference = caseNoticeReference(w.rows()[0]?.id ?? "");
    for (const text of [w.seen[0], posts[0]]) {
      expect(text).toContain("A case is Under attack. Warden's safety check held back the details.");
      expect(text).toContain(`Case page: /c/k-${SHA_A.slice(0, 8)}`);
      expect(text).toContain(`Notice ID: ${reference}`);
      expect(text).not.toContain("example.invalid");
    }
    expect(w.rows().map((r) => [r.state, r.withheld_reason])).toEqual([
      ["withheld", "delivery_gate"],
      ["withheld", "delivery_gate"],
    ]);
  });

  it("tells a fixed alert the provider took from a refusal before any request", async () => {
    const signals = async (w: ReturnType<typeof world>, now: number) =>
      caseNoticeSignals(await w.status(), now, "111122223333" as never).map((s) => s.subject);
    const minutes = 5 * 60_000;
    // The writer is unproved for 25 hours, then the details are held back and the fixed alert goes.
    const w = world();
    await (await refusedCase(w)).commit();
    const posts: string[] = [];
    await w.sweep({ ...w.mail, gate: realGate }, false);
    const wait = 25 * 3_600_000;
    w.advance(wait);
    await w.sweep({ ...w.mail, gate: realGate }, true, undefined, { slack: slackTo(posts) });
    expect([w.seen.length, posts.length]).toEqual([1, 1]);
    for (const row of w.rows())
      expect(row).toMatchObject({
        state: "withheld",
        withheld_reason: "delivery_gate",
        tries: [{ at: at(wait), outcome: "provider_accepted" }],
      });
    expect(await signals(w, epoch + wait + minutes)).toEqual([
      "case_alert.C-00000000.refused",
      "case_alert.email.refused",
    ]);
    expect(await signals(w, epoch + wait + DAY_MS)).toEqual([]);
    const status = await w.status();
    expect(status).toMatchObject({ accepted: 0, fixedAccepted: 2, withheld: 0 });
    expect(casePublications(status)).toMatchObject([{ at: at(wait), route: "notice" }]);
    const html = caseNoticeSection(status);
    expect(html).toContain("2 accepted as a fixed alert with the details held back, 0 stopped");
    expect(html).toContain("a fixed alert was accepted by the mail service");
    expect(html).toContain("a fixed alert was accepted by the channel");
    expect(html).not.toMatch(/not sent/i);

    // The check refuses every text: no request, and only the time of the refusal goes on record.
    const v = world();
    await (await refusedCase(v)).commit();
    const gate: MailSendDeps["gate"] = () => ({ ok: false, codes: ["URL_IN_TEXT"] });
    await v.sweep({ ...v.mail, gate });
    expect(v.seen).toEqual([]);
    expect(v.rows()).toMatchObject([{ state: "withheld", withheld_reason: "delivery_gate" }]);
    expect(v.rows()[0]).not.toHaveProperty("tries");
    expect(await signals(v, epoch + minutes)).toEqual(["case_alert.email.refused"]);
    const none = await v.status();
    if (none === "unread") throw new Error("the record is not readable");
    expect(none.notices).toMatchObject([{ refused_at: at(0) }]);
    expect(none.notices[0]?.tries).toBeUndefined();
    expect(none).toMatchObject({ accepted: 0, fixedAccepted: 0, withheld: 1 });
    expect(casePublications(none)).toEqual([]);
    expect(caseNoticeSection(none)).toContain("no acceptance recorded");
    expect(caseNoticeSection(none)).not.toContain("a fixed alert was accepted");
    expect(caseNoticeSection(none)).toContain(`held back ${at(0)}`);
    expect(caseNoticeSection(none)).not.toContain("last try");
  });

  it("raises a refusal for a day from when the check refused, however long the alert had waited", async () => {
    const wait = 25 * 3_600_000;
    const minutes = 5 * 60_000;
    // The check reads the console's address as an account number, so it refuses all three texts of the email.
    const frame: MailSendDeps["frame"] = (d) =>
      frameMail(d, { install_seal: null, consoleHost: "warden-111122223333.example.com" });
    const signals = async (w: ReturnType<typeof world>, now: number) =>
      caseNoticeSignals(await w.status(), now, "111122223333" as never).map((s) => s.subject);
    for (const waited of [0, wait]) {
      const w = world();
      await (await refusedCase(w)).commit();
      const mail = { ...w.mail, frame, gate: realGate };
      if (waited > 0) await w.sweep(mail, false);
      w.advance(waited);
      const onFailedFirst = vi.fn();
      await w.sweep(mail, true, undefined, { onFailedFirst });
      await w.sweep(mail, true, undefined, { onFailedFirst });
      expect(w.seen).toEqual([]);
      expect(onFailedFirst).not.toHaveBeenCalled();
      expect(await signals(w, epoch + waited + minutes)).toEqual(["case_alert.email.refused"]);
      expect(await signals(w, epoch + waited + DAY_MS)).toEqual([]);
    }

    // A channel's check refuses both texts after an earlier post had failed.
    const v = world();
    await (await v.stage()).commit();
    const posts: string[] = [];
    let up = false;
    const slack = slackTo(posts, {
      onPost: () => {
        if (!up) throw new Error("ECONNRESET");
      },
    });
    await v.sweep(v.mail, true, undefined, { slack });
    up = true;
    v.advance(wait);
    const onFailedFirst = vi.fn();
    const refusing = { ...slack, deps: { ...slack.deps, frame: () => ({ subject: "Warden", lines: [TRIPPED] }) } };
    await v.sweep(v.mail, true, undefined, { slack: refusing, onFailedFirst });
    expect(posts).toEqual([]);
    expect(onFailedFirst).not.toHaveBeenCalled();
    expect(await signals(v, epoch + wait + minutes)).toEqual(["case_alert.C-00000000.refused"]);
    const status = await v.status();
    if (status === "unread") throw new Error("the record is not readable");
    expect(status.notices.find((n) => n.target !== undefined)).toMatchObject({
      refused_at: at(wait),
      tries: [{ at: at(0), outcome: "send_failed" }],
    });
  });

  it("takes no refusal for a sign that another sender's marker is its own", async () => {
    const w = world();
    await (await refusedCase(w)).commit();
    const posts: string[] = [];
    const down = slackTo(posts, { resolve: () => Promise.reject(new Error("EAI_AGAIN")) });
    const gate: MailSendDeps["gate"] = () => ({ ok: false, codes: ["URL_IN_TEXT"] });
    await w.sweep({ ...w.mail, gate }, true, undefined, { slack: { ...down, staged: [] } });
    expect(w.rows().map((r) => r.state)).toEqual(["withheld", "pending"]);
    w.bucket.putJson(w.legacy("log"), { v: 1, sent: [{ key: `${SHA_A}|under_attack|${since}`, since }] });
    await w.sweep({ ...w.mail, gate }, true, undefined, { slack: slackTo(posts) });
    expect(posts).toEqual([]);
    expect(w.rows().find((r) => r.target !== undefined)).toMatchObject({ withheld_reason: "legacy" });
  });

  it.each(["another sender's", "its own"])(
    "posts under its own marker only, when channels are read after the check refused every text of the email (%s marker)",
    async (whose) => {
      const w = world();
      await (await refusedCase(w)).commit();
      const posts: string[] = [];
      const unread = { slack: { ...slackTo(posts), signed: null } };
      const gated: MailSendDeps = { ...w.mail, gate: () => ({ ok: false, codes: ["URL_IN_TEXT"] }) };
      if (whose === "its own") {
        // A first turn writes the marker, and the last proof before the request fails.
        const no = { ...unread, stillOwned: () => Promise.resolve(false) };
        await expect(w.sweep(w.mail, true, undefined, no)).rejects.toThrow(CaseNoticeWriterUnproved);
      }
      await w.sweep(gated, true, undefined, unread);
      expect(w.rows()).toMatchObject([{ state: "withheld", withheld_reason: "delivery_gate" }]);
      if (whose !== "its own")
        w.bucket.putJson(w.legacy("log"), { v: 1, sent: [{ key: `${SHA_A}|under_attack|${since}`, since }] });
      for (let i = 0; i < 2; i++) await w.sweep(gated, true, undefined, { slack: slackTo(posts) });
      expect(posts).toHaveLength(whose === "its own" ? 1 : 0);
      expect(w.rows().find((r) => r.target !== undefined)).toMatchObject(
        whose === "its own"
          ? { withheld_reason: "delivery_gate", tries: [{ outcome: "provider_accepted" }] }
          : { state: "withheld", withheld_reason: "legacy" },
      );
    },
  );

  it("stores a subject the first public release ends with one account, and names the attacked one when it sends", async () => {
    const [home, victim] = ["111122223333", "777777777777"];
    const named = `Under attack: case k-${SHA_A.slice(0, 8)}`;
    const w = world();
    const intentFor = (account: string | undefined) => {
      const headline = { slots: account === undefined ? {} : { account } };
      const record = {
        case: { case_id: SHA_A, origin: "chain", headline, actors: [], blast_radius: null, opened_at: since },
        case_sha256: SHA_B,
        active_since: since,
      };
      const notice = { case_id: SHA_A, kind: "under_attack", since, severity: "critical", dark: [] };
      const index = {
        run_id: ulid(epoch - 1000, new Uint8Array(10)),
        at: detected_at,
        cases: [
          { case_id: SHA_A, case_sha256: SHA_B, status: "active_attack", phase: "live", updated_at: detected_at },
        ],
      };
      return caseNoticeIntentOf(
        INSTANCE,
        "full",
        SHA_A,
        index as never,
        SHA_B,
        { cases: [record], notices: [notice], detected_at } as never,
        () => ({ mode: "unknown" }),
        home,
      );
    };
    const [candidate] = intentFor(victim).candidates;
    if (candidate === undefined) throw new Error("no candidate");
    // The released sender frames a stored draft with this function and the install's account, whatever the draft says.
    expect(framedSubject(candidate.draft.subject, home)).toBe(`${named} (account ending 3333)`);
    expect(candidate.draft.lines.filter((l) => l === "Affected account: ending 7777.")).toHaveLength(1);
    for (const account of [home, undefined, "not an account"])
      expect(intentFor(account).candidates[0]?.draft.lines.join(" ")).not.toContain("Affected account");

    await (await w.stage("full", { candidates: [{ ...candidate, since }] })).commit();
    const subjects: string[] = [];
    const posts: string[] = [];
    await w.sweep(
      {
        ...w.mail,
        frame: (d) => frameMail(d, { install_seal: null, account: home }),
        publish: (subject, text) => {
          subjects.push(subject);
          w.seen.push(text);
          return Promise.resolve();
        },
      },
      true,
      undefined,
      { slack: slackTo(posts) },
    );
    expect(subjects).toEqual([`${named} (account ending 7777)`]);
    expect(posts[0]).toContain(`${named} (account ending 7777)`);
    expect(w.seen[0]).toContain("Affected account: ending 7777.");
    expect(w.seen[0]).toContain("Reported by the Warden install in account ending 3333.");
  });

  it("keeps trying the fixed alert when the provider fails", async () => {
    const w = world();
    await (await refusedCase(w)).commit();
    const posts: string[] = [];
    const down = slackTo(posts, { onPost: () => Promise.reject(new Error("connection refused")) });
    const publish = () => Promise.reject(new Error("throttled"));
    await w.sweep({ ...w.mail, gate: realGate, publish }, true, undefined, { slack: down });
    expect(w.rows().map((r) => [r.state, r.tries?.map((t) => t.outcome)])).toEqual([
      ["pending", ["send_failed"]],
      ["pending", ["send_failed"]],
    ]);
    w.advance(CASE_NOTICE_RETRY_WAITS_MS[0] ?? 0);
    await w.sweep({ ...w.mail, gate: realGate }, true, undefined, { slack: slackTo(posts) });
    expect([w.seen.length, posts.length]).toEqual([1, 1]);
    expect(w.rows().every((r) => r.state === "withheld" && r.withheld_reason === "delivery_gate")).toBe(true);
  });

  it("tries a failed webhook again with a new delivery id and the same Notice ID, and holds no Slack alert", async () => {
    const w = world();
    await (await w.stage()).commit();
    const posts: string[] = [];
    const url = "https://hooks.example.com/alarms";
    const hook = { target_id: "C-0000000d", url, format: "json" as const };
    const tries: { delivery: string; notice: string }[] = [];
    let status = 503;
    let requests = 0;
    const slack = slackTo(posts);
    const more = {
      slack: {
        ...slack,
        signed: [{ channel_id: hook.target_id, fp: slackWebhookFingerprint(url) }, ...(slack.signed ?? [])],
        hooks: {
          targets: [hook],
          send: async (target, entry, draft, _fixed, deadline) => {
            const delivery = newDeliveryId();
            tries.push({ delivery, notice: caseNoticeReference(entry.notice_id ?? entry.id) });
            const [statement] = await sendWebhooks([target], { text: draft.subject }, "notice", {
              ...slack.deps,
              signer: stagedCourierSigner("test-only-courier-value".repeat(2)) as CourierSigner,
              newId: () => delivery,
              now: () => epoch,
              deadline,
              singleAttempt: true,
              transport: () => {
                requests++;
                return Promise.resolve({ status });
              },
              gate: (body) => ({ ok: true, body: body as { text: string } }),
              withheld: () => "held back",
            });
            if (statement === undefined) throw new Error("no statement");
            return statement;
          },
        },
      },
    } satisfies Partial<SweepInput>;
    const states = () => w.rows().map((r) => [r.target?.channel_id, r.state, r.tries?.map((t) => t.outcome)]);
    await w.sweep(w.mail, true, undefined, more);
    expect(posts).toHaveLength(1);
    expect(states()).toContainEqual(["C-0000000d", "pending", ["send_failed"]]);
    status = 200;
    w.advance(CASE_NOTICE_RETRY_WAITS_MS[0] ?? 0);
    await w.sweep(w.mail, true, undefined, more);
    expect(states()).toContainEqual(["C-0000000d", "provider_accepted", ["send_failed", "provider_accepted"]]);
    expect(posts).toHaveLength(1);
    expect([tries.length, requests]).toEqual([2, 2]);
    expect(new Set(tries.map((t) => t.delivery)).size).toBe(2);
    expect(new Set(tries.map((t) => t.notice)).size).toBe(1);
  });

  it("keeps a webhook's alert waiting, with no try spent, while it cannot be signed", async () => {
    const w = world();
    await (await w.stage()).commit();
    const signed = [{ channel_id: "C-0000000d", fp: slackWebhookFingerprint("https://hooks.example.com/alarms") }];
    await w.sweep(w.mail, true, undefined, { slack: { ...slackTo([]), signed, staged: [] } });
    expect(w.rows().map((r) => [r.target?.channel_id, r.state, r.tries?.length])).toEqual([
      [undefined, "provider_accepted", 1],
      ["C-0000000d", "pending", undefined],
    ]);
  });

  it("hands the marker's ownership to a channel added later when the gate then withholds the email", async () => {
    const w = world();
    await (await w.stage()).commit();
    const posts: string[] = [];
    const unread = { ...slackTo(posts), signed: null };
    const no = () => Promise.resolve(false);
    await expect(w.sweep(w.mail, true, undefined, { slack: unread, stillOwned: no })).rejects.toThrow();
    expect(w.rows()).toMatchObject([{ state: "pending", withheld_reason: "ownership" }]);
    const gated: MailSendDeps = { ...w.mail, gate: () => ({ ok: false, codes: ["URL_IN_TEXT"] }) };
    const down = slackTo(posts, { resolve: () => Promise.reject(new Error("EAI_AGAIN")) });
    await w.sweep(gated, true, undefined, { slack: down });
    expect(w.rows().map((r) => [r.state, r.withheld_reason])).toEqual([
      ["withheld", "delivery_gate"],
      ["pending", "ownership"],
    ]);
    await w.sweep(gated, true, undefined, { slack: slackTo(posts) });
    expect(posts).toHaveLength(1);
  });

  it("keeps its marker when the write landed and the client's repeat of it was refused", async () => {
    const w = world();
    await (await w.stage()).commit();
    const { putBytesConditional } = StateStore.prototype;
    let landed = 0;
    const put = vi.spyOn(StateStore.prototype, "putBytesConditional").mockImplementation(async function (
      this: StateStore,
      ...args
    ) {
      const written = await putBytesConditional.apply(this, args);
      // The same request again, with the version it already replaced.
      if (args[0] === w.legacy() && ++landed === 1) return await putBytesConditional.apply(this, args);
      return written;
    });
    const no = { stillOwned: () => Promise.resolve(false) };
    await expect(w.sweep(w.mail, true, undefined, no)).rejects.toThrow(CaseNoticeWriterUnproved);
    put.mockRestore();
    expect(landed).toBe(1);
    expect(w.rows()).toMatchObject([{ state: "pending", withheld_reason: "ownership" }]);
    await w.sweep();
    expect(w.seen).toHaveLength(1);
  });
});

// Times as real scans write them: a case is dated by its last evidence, which closing leaves alone, and that is before
// the scan that finds the attack, whose index is written a moment later.
describe("case alerts when a scan closes the case with no new evidence", () => {
  const HOUR_MS = 3_600_000;
  const MINUTE_MS = 60_000;
  const evidence = at(-5 * MINUTE_MS);
  type Change = Partial<CaseIndex["cases"][number]>;
  type Candidate = CaseNoticeIntent["candidates"][number];
  const history = (...changes: [ms: number, to: "active_attack" | "closed"][]): Change["history"] => ({
    changes: changes.map(([ms, to]) => ({
      at: at(ms),
      case_id: SHA_A,
      kind: "status" as const,
      from: to === "closed" ? ("active_attack" as const) : null,
      to,
      basis: to === "closed" ? ("signed_close" as const) : ("signal" as const),
    })),
  });
  const candidate = (from: string, kind: Candidate["kind"] = "under_attack"): Candidate => ({
    case_id: SHA_A,
    case_sha256: SHA_B,
    kind,
    since: from,
    severity: "critical",
    draft: { subject: "Warden: Under attack", lines: ["A case was judged and committed."] },
  });
  // A scan that starts now and writes its index at `ms`, half a second after it judged the case.
  const scan = async (
    w: ReturnType<typeof world>,
    ms: number,
    change: Change,
    candidates: Candidate[] = [],
    profile: "full" | "log" = "full",
    ids?: readonly string[],
  ) => {
    const updated_at = change.updated_at ?? evidence;
    const closed = change.status === "closed" ? [{ case_id: SHA_A, at: updated_at }] : [];
    const run = await w.stage(
      profile,
      { detected_at: at(ms - 500), candidates, closed },
      { ...change, updated_at },
      undefined,
      ids,
      at(ms),
    );
    await run.commit();
    return run;
  };
  const unreadable = (posts: string[]) => ({ slack: { ...slackTo(posts), signed: null } });
  const ofRun = (w: ReturnType<typeof world>, run: { run_id: string }) =>
    w.rows().filter((r) => r.source_run_id === run.run_id);

  it.each([
    { sameSweep: false, dated: "with no history" },
    { sameSweep: true, dated: "with no history" },
    { sameSweep: false, dated: "by its history" },
    { sameSweep: true, dated: "by its history" },
  ])(
    "sends one email and nothing late, and alerts again on a reopen ($dated, same sweep: $sameSweep)",
    async ({ sameSweep, dated }) => {
      const w = world();
      const posts: string[] = [];
      const told = dated === "by its history";
      const first = await scan(w, 0, {}, [candidate(evidence)]);
      await w.sweep(w.mail, true, undefined, unreadable(posts));
      expect([w.seen.length, posts.length]).toEqual([1, 0]);
      w.advance(HOUR_MS);
      const shut = history([-500, "active_attack"], [HOUR_MS - 1000, "closed"]);
      await scan(w, HOUR_MS, { status: "closed", ...(told && { history: shut }) });
      if (!sameSweep) {
        await w.sweep(w.mail, true, undefined, unreadable(posts));
        expect(w.outbox().closed).toEqual([{ case_id: SHA_A, at: at(told ? HOUR_MS - 1000 : HOUR_MS) }]);
      }
      for (let i = 0; i < 3; i++) await w.sweep(w.mail, true, undefined, { slack: slackTo(posts) });
      expect([w.seen.length, posts.length]).toEqual([1, 0]);
      expect(ofRun(w, first)).toHaveLength(1);
      expect(w.outbox().checked.every((r) => r.processed)).toBe(true);
      const { closed } = w.outbox();

      // A scan that carries the closure moves no time.
      w.advance(HOUR_MS / 2);
      await scan(w, 1.5 * HOUR_MS, { status: "closed", ...(told && { history: shut }) }, [], "log");
      await w.sweep(w.mail, true, undefined, { slack: slackTo(posts) });
      expect(w.outbox().closed).toEqual(closed);

      // The case reopens on evidence from before the closure was seen, and stays open in the scan after.
      w.advance(HOUR_MS / 2);
      const again = at(HOUR_MS - 5 * 60_000);
      const reopened = await scan(w, 2 * HOUR_MS, { updated_at: again }, [candidate(again)]);
      await w.sweep(w.mail, true, undefined, { slack: slackTo(posts) });
      expect([w.seen.length, posts.length]).toEqual([2, 1]);
      expect(ofRun(w, reopened)).toMatchObject([{ boundary: closed[0]?.at }, { boundary: closed[0]?.at }]);
      w.advance(HOUR_MS);
      await scan(w, 3 * HOUR_MS, { updated_at: again }, [candidate(again)]);
      for (let i = 0; i < 2; i++) await w.sweep(w.mail, true, undefined, { slack: slackTo(posts) });
      expect([w.seen.length, posts.length]).toEqual([2, 1]);
    },
  );

  it("alerts once on the reopened attack when one sweep reads the attack, its close and its reopening", async () => {
    const w = world();
    const posts: string[] = [];
    const first = await scan(w, 0, {}, [candidate(evidence)]);
    await w.sweep(w.mail, true, undefined, unreadable(posts));
    w.advance(HOUR_MS);
    await scan(w, HOUR_MS, { status: "closed" });
    w.advance(HOUR_MS);
    const again = at(2 * HOUR_MS - 60_000);
    const reopened = await scan(w, 2 * HOUR_MS, { updated_at: again }, [candidate(again)]);
    for (let i = 0; i < 3; i++) await w.sweep(w.mail, true, undefined, { slack: slackTo(posts) });
    expect([w.seen.length, posts.length]).toEqual([2, 1]);
    expect(ofRun(w, first).map((r) => r.target)).toEqual([undefined]);
    expect(ofRun(w, reopened)).toHaveLength(2);
    expect(w.outbox().checked.every((r) => r.processed)).toBe(true);
  });

  it.each([
    ["at the time of the last evidence, as v0.1.0 dates it", -5 * 60_000, 1],
    ["when the scan judged it", -500, 0],
    ["when the scan wrote its index", 0, 0],
  ])("keeps a scan's own email and episode when an end is on record %s", async (_, ms, late) => {
    const w = world();
    const posts: string[] = [];
    await scan(w, 0, {}, [candidate(evidence)]);
    await w.sweep(w.mail, true, undefined, unreadable(posts));
    const [email] = w.rows();
    w.fill({ ...w.outbox(), closed: [{ case_id: SHA_A, at: at(ms) }] });
    for (let i = 0; i < 3; i++) await w.sweep(w.mail, true, undefined, { slack: slackTo(posts) });
    expect([w.seen.length, posts.length]).toEqual([1, late]);
    expect(w.rows().find((r) => r.target === undefined)).toEqual(email);
    expect(new Set(w.rows().map((r) => r.episode))).toEqual(new Set([email?.episode]));
    expect(w.outbox().checked.every((r) => r.processed)).toBe(true);
  });

  it("does not end a reopened attack by a scan that overlapped it and still carries the old closure", async () => {
    const w = world();
    const posts: string[] = [];
    const more = { slack: slackTo(posts) };
    const shut = history([-500, "active_attack"], [HOUR_MS - 1000, "closed"]);
    await scan(w, 0, {}, [candidate(evidence)]);
    w.advance(HOUR_MS);
    await scan(w, HOUR_MS, { status: "closed", history: shut });
    await w.sweep(w.mail, true, undefined, more);
    w.advance(HOUR_MS);
    const again = at(2 * HOUR_MS - 60_000);
    await scan(w, 2 * HOUR_MS, { updated_at: again }, [candidate(again)], "log");
    await w.sweep(w.mail, true, undefined, unreadable(posts));
    expect([w.seen.length, posts.length]).toEqual([2, 1]);
    // Its channels come back in the sweep that reads the carried closure.
    w.advance(1200_000);
    await scan(w, 2 * HOUR_MS + 1200_000, { status: "closed", history: shut });
    for (let i = 0; i < 2; i++) {
      await w.sweep(w.mail, true, undefined, more);
      expect([w.seen.length, posts.length]).toEqual([2, 2]);
    }
    expect(w.outbox().checked.every((r) => r.processed)).toBe(true);
    expect(w.outbox().closed).toEqual([{ case_id: SHA_A, at: at(HOUR_MS - 1000) }]);
    w.advance(HOUR_MS);
    await scan(w, 3 * HOUR_MS + 1200_000, { updated_at: again }, [candidate(again)], "log");
    for (let i = 0; i < 2; i++) await w.sweep(w.mail, true, undefined, more);
    expect([w.seen.length, posts.length]).toEqual([2, 2]);
    expect(w.outbox().checked.every((r) => r.processed)).toBe(true);
  });

  it("ends an attack that a longer scan judged after a shorter one, started later, saw it closed", async () => {
    const w = world();
    const posts: string[] = [];
    // The shorter scan's closure is dated before the longer scan's detection.
    w.advance(20 * 60_000);
    await scan(w, 20 * 60_000, {}, [candidate(evidence)]);
    await scan(w, 60_000, { status: "closed", history: history([30_000, "closed"]) }, [], "log");
    await w.sweep(w.mail, true, undefined, unreadable(posts));
    for (let i = 0; i < 3; i++) await w.sweep(w.mail, true, undefined, { slack: slackTo(posts) });
    expect([w.seen.length, posts.length]).toEqual([1, 0]);
    expect(w.outbox().checked.every((r) => r.processed)).toBe(true);
  });

  it.each([
    ["the shorter scans", MINUTE_MS],
    ["a close that also ran past the reopening", 21 * MINUTE_MS],
  ])("alerts on an attack that reopened and closed again while a longer scan ran, with %s", async (_, closeAt) => {
    const w = world();
    const posts: string[] = [];
    const more = { slack: slackTo(posts) };
    const [on, onAgain] = [MINUTE_MS / 2, 8 * MINUTE_MS];
    const again = at(4 * MINUTE_MS);
    w.advance(30 * MINUTE_MS);
    const long = await scan(w, 20 * MINUTE_MS, {}, [candidate(evidence)]);
    await scan(w, closeAt, { status: "closed", history: history([on, "closed"]) }, [], "log");
    const reopened = await scan(w, 5 * MINUTE_MS, { updated_at: again }, [candidate(again)], "log");
    await w.sweep(w.mail, true, undefined, unreadable(posts));
    for (let i = 0; i < 3; i++) await w.sweep(w.mail, true, undefined, more);
    // The first attack is over before its channels come back, and the second is not.
    expect([w.seen.length, posts.length]).toEqual([2, 1]);
    expect(ofRun(w, long).map((r) => r.target)).toEqual([undefined]);
    expect(ofRun(w, reopened)).toMatchObject([{ boundary: at(on) }, { boundary: at(on) }]);
    expect(w.outbox().closed).toEqual([{ case_id: SHA_A, at: at(on) }]);

    // Both are still inside the longer scan's time: the second attack ends, and a third is alerted.
    const shut = history([on, "closed"], [4 * MINUTE_MS, "active_attack"], [onAgain, "closed"]);
    await scan(w, 9 * MINUTE_MS, { status: "closed", updated_at: again, history: shut }, [], "log");
    const third = at(11 * MINUTE_MS);
    await scan(w, 12 * MINUTE_MS, { updated_at: third }, [candidate(third)], "log");
    for (let i = 0; i < 3; i++) await w.sweep(w.mail, true, undefined, more);
    expect([w.seen.length, posts.length]).toEqual([3, 2]);
    expect(w.outbox().closed).toEqual([{ case_id: SHA_A, at: at(onAgain) }]);
    expect(w.outbox().checked.every((r) => r.processed)).toBe(true);
  });

  it.each([true, false])(
    "dates a close no later than its own scan when a longer one judged the attack after it (dated by its history: %s)",
    async (told) => {
      const w = world();
      const posts: string[] = [];
      const more = { slack: slackTo(posts) };
      w.advance(20 * MINUTE_MS);
      await scan(w, 20 * MINUTE_MS, {}, [candidate(evidence)]);
      const shut = told ? { history: history([MINUTE_MS / 2, "closed"]) } : {};
      await scan(w, MINUTE_MS, { status: "closed", ...shut }, [], "log");
      const again = at(4 * MINUTE_MS);
      const reopened = await scan(w, 5 * MINUTE_MS, { updated_at: again }, [candidate(again)], "log");
      for (let i = 0; i < 3; i++) await w.sweep(w.mail, true, undefined, more);
      expect([w.seen.length, posts.length]).toEqual([2, 2]);
      expect(ofRun(w, reopened)).toHaveLength(2);
      expect(w.outbox().closed).toEqual([{ case_id: SHA_A, at: at(told ? MINUTE_MS / 2 : MINUTE_MS) }]);
      expect(w.outbox().checked.every((r) => r.processed)).toBe(true);
    },
  );

  it("ends a blind episode that reopened as the case closed, and alerts when the account goes blind again", async () => {
    const w = world();
    const posts: string[] = [];
    const more = { slack: slackTo(posts) };
    const blind = { status: "suspected", phase: "blind" } as const;
    await scan(w, 0, blind, [candidate(evidence, "blinded")]);
    await w.sweep(w.mail, true, undefined, more);
    w.advance(20 * MINUTE_MS);
    await scan(w, 20 * MINUTE_MS, { status: "closed", phase: "blind" });
    // Judged at the very time the close is dated, and written half a second later.
    const reopened = await scan(w, 20 * MINUTE_MS + 500, blind, [candidate(evidence, "blinded")], "log");
    w.advance(1000);
    await w.sweep(w.mail, true, undefined, unreadable(posts));
    expect([w.seen.length, posts.length]).toEqual([2, 1]);
    const end = at(20 * MINUTE_MS);
    expect(w.outbox().blind_ended).toEqual([{ case_id: SHA_A, at: end }]);
    expect(ofRun(w, reopened)).toMatchObject([{ boundary: end, detected_at: end }]);

    // The scan that reads the account again is read in the sweep that brings the channels back.
    w.advance(20 * MINUTE_MS);
    await scan(w, 40 * MINUTE_MS, { status: "suspected", phase: "live" });
    for (let i = 0; i < 3; i++) await w.sweep(w.mail, true, undefined, more);
    expect([w.seen.length, posts.length]).toEqual([2, 1]);
    expect(w.outbox().blind_ended).toEqual([{ case_id: SHA_A, at: at(40 * MINUTE_MS) }]);

    w.advance(20 * MINUTE_MS);
    await scan(w, 60 * MINUTE_MS, blind, [candidate(at(55 * MINUTE_MS), "blinded")]);
    for (let i = 0; i < 2; i++) await w.sweep(w.mail, true, undefined, more);
    expect([w.seen.length, posts.length]).toEqual([3, 2]);
    expect(w.outbox().checked.every((r) => r.processed)).toBe(true);
  });

  const ending = [
    { kind: "under_attack", open: {}, over: { status: "closed" } },
    { kind: "blinded", open: { status: "suspected", phase: "blind" }, over: { status: "suspected", phase: "live" } },
  ] as const;
  it.each(ending.flatMap((e) => [false, true].map((swept) => ({ ...e, swept }))))(
    "repeats no $kind alert that a shorter scan saw end when the channels come back 31 days later (swept before: $swept)",
    async ({ kind, open, over, swept }) => {
      const w = world();
      const posts: string[] = [];
      w.advance(20 * MINUTE_MS);
      const long = await scan(w, 20 * MINUTE_MS, open, [candidate(evidence, kind)]);
      w.advance(30_000);
      await scan(w, 2 * MINUTE_MS, over, [], "log");
      await w.sweep(w.mail, true, undefined, unreadable(posts));
      expect([w.seen.length, posts.length]).toEqual([1, 0]);
      w.advance(31 * DAY_MS);
      if (swept) {
        // Until its scan is read in full, only the email's row stops a repeat.
        await w.sweep(w.mail, true, undefined, unreadable(posts));
        expect(ofRun(w, long)).toMatchObject([{ kind, state: "provider_accepted" }]);
      }
      for (let i = 0; i < 3; i++) await w.sweep(w.mail, true, undefined, { slack: slackTo(posts) });
      expect([w.seen.length, posts.length]).toEqual([1, 0]);
      expect(w.outbox().checked.every((r) => r.processed)).toBe(true);
      expect(w.rows()).toEqual([]);
    },
  );

  it.each(ending)(
    "repeats no $kind alert that ended in a scan still unread 31 days later, when the unread scans leave its case list no room",
    async ({ kind, open, over }) => {
      const w = world();
      const posts: string[] = [];
      // Scans that never commit fill the room for case lists but for one case.
      const others = upTo(23_474, (i) => idOf(i + 1));
      for (let i = 0; i < others.length; i += 500)
        await w.stage("full", { candidates: [] }, {}, undefined, others.slice(i, i + 500));
      for (let i = 0; i < 12; i++) await w.sweep(w.mail, true, undefined, unreadable(posts));
      expect(w.outbox().checked.flatMap((r) => r.affected ?? [])).toHaveLength(others.length);

      w.advance(20 * MINUTE_MS);
      const alerts = [SHA_A, SHA_B].map((case_id) => ({ ...candidate(evidence, kind), case_id }));
      const long = await scan(w, 20 * MINUTE_MS, open, alerts, "full", [SHA_A, SHA_B]);
      w.advance(30_000);
      await scan(w, 2 * MINUTE_MS, over, [], "log");
      for (let i = 0; i < 7; i++) await w.sweep(w.mail, true, undefined, unreadable(posts));
      const read = () => w.outbox().checked.find((r) => r.run_id === long.run_id);
      expect([w.seen.length, posts.length]).toEqual([2, 0]);
      expect(read()).toMatchObject({ processed: false, applied: [SHA_A] });

      w.advance(31 * DAY_MS);
      for (let i = 0; i < 6; i++) await w.sweep(w.mail, true, undefined, unreadable(posts));
      expect(read()).toMatchObject({ processed: false, applied: [SHA_A] });
      expect(ofRun(w, long).map((r) => r.case_id)).toEqual([SHA_A, SHA_B]);
      for (let i = 0; i < 6; i++) await w.sweep(w.mail, true, undefined, { slack: slackTo(posts) });
      // The other case is still open, so its channel gets the one post.
      expect([w.seen.length, posts.length]).toEqual([2, 1]);
      expect(read()?.processed).not.toBe(false);
      // With its scan read in full, the next sweep lets the ended alert's row go.
      await w.sweep(w.mail, true, undefined, { slack: slackTo(posts) });
      expect(ofRun(w, long).map((r) => r.case_id)).toEqual([SHA_B, SHA_B]);
      expect([w.seen.length, posts.length]).toEqual([2, 1]);
    },
  );

  const firstShut = history([-500, "active_attack"], [HOUR_MS - 1000, "closed"]);
  const untold = [
    { told: "trimmed", change: { history: { trimmed: true, changes: [] } } },
    { told: "absent", change: {} },
  ] satisfies { told: string; change: Change }[];
  const firsts = [{ told: "in full", change: { history: firstShut } }, ...untold];
  // One attack, alerted and closed, that reopens while its channels cannot be read.
  const reopenedAfter = async (first: Change, again: string, last = again) => {
    const w = world();
    const posts: string[] = [];
    const more = { slack: slackTo(posts) };
    await scan(w, 0, {}, [candidate(evidence)]);
    await w.sweep(w.mail, true, undefined, more);
    w.advance(HOUR_MS);
    await scan(w, HOUR_MS, { status: "closed", ...first });
    await w.sweep(w.mail, true, undefined, more);
    const { closed } = w.outbox();
    expect(closed[0]?.at).toBe(first.history?.changes.length ? at(HOUR_MS - 1000) : at(HOUR_MS));
    w.advance(HOUR_MS);
    const reopened = await scan(w, 2 * HOUR_MS, { updated_at: last }, [candidate(again)]);
    await w.sweep(w.mail, true, undefined, unreadable(posts));
    expect([w.seen.length, posts.length]).toEqual([2, 1]);
    return { w, posts, more, closed, reopened };
  };

  it.each(
    firsts.flatMap((first) =>
      untold.flatMap((carried) =>
        (["with it", "a sweep later", "a sweep before"] as const).map((back) => ({ first, carried, back })),
      ),
    ),
  )(
    "keeps the first closing time (history $first.told) when a scan still carries it (history $carried.told, channels back $back)",
    async ({ first, carried, back }) => {
      const again = at(2 * HOUR_MS - MINUTE_MS);
      const { w, posts, more, closed, reopened } = await reopenedAfter(first.change, again);
      w.advance(20 * MINUTE_MS);
      if (back === "a sweep before") await w.sweep(w.mail, true, undefined, more);
      await scan(w, 2 * HOUR_MS + 20 * MINUTE_MS, { status: "closed", ...carried.change }, [], "log");
      if (back === "a sweep later") await w.sweep(w.mail, true, undefined, unreadable(posts));
      await w.sweep(w.mail, true, undefined, more);
      expect([w.seen.length, posts.length]).toEqual([2, 2]);
      expect(w.outbox().closed).toEqual(closed);
      const boundary = closed[0]?.at;
      expect(ofRun(w, reopened)).toMatchObject([{ boundary }, { boundary, state: "provider_accepted" }]);

      w.advance(HOUR_MS);
      await scan(w, 3 * HOUR_MS + 20 * MINUTE_MS, { updated_at: again }, [candidate(again)]);
      for (let i = 0; i < 2; i++) await w.sweep(w.mail, true, undefined, more);
      expect([w.seen.length, posts.length]).toEqual([2, 2]);
      expect(w.outbox().checked.every((r) => r.processed)).toBe(true);
    },
  );

  // A second closure holds the evidence the attack reopened on. Without newer evidence, nothing says it is the first.
  it.each(
    firsts.flatMap((first) =>
      untold.flatMap((second) => [
        { first, second, on: "newer evidence", again: 2 * HOUR_MS - MINUTE_MS, last: 2 * HOUR_MS - MINUTE_MS },
        { first, second, on: "evidence from before the close", again: 50 * MINUTE_MS, last: 50 * MINUTE_MS },
        { first, second, on: "the first evidence", again: -6 * MINUTE_MS, last: -5 * MINUTE_MS },
      ]),
    ),
  )(
    "ends an attack that reopened on $on by its second closure (histories $first.told, $second.told), and alerts on the next",
    async ({ first, second, again, last }) => {
      const { w, posts, more } = await reopenedAfter(first.change, at(again), at(last));
      w.advance(HOUR_MS);
      await scan(w, 3 * HOUR_MS, { status: "closed", updated_at: at(last), ...second.change });
      for (let i = 0; i < 2; i++) await w.sweep(w.mail, true, undefined, more);
      // The channels come back after the end, so they get nothing late.
      expect([w.seen.length, posts.length]).toEqual([2, 1]);
      expect(w.outbox().closed).toEqual([{ case_id: SHA_A, at: at(3 * HOUR_MS) }]);
      w.advance(HOUR_MS);
      const third = at(4 * HOUR_MS - MINUTE_MS);
      await scan(w, 4 * HOUR_MS, { updated_at: third }, [candidate(third)]);
      for (let i = 0; i < 2; i++) await w.sweep(w.mail, true, undefined, more);
      expect([w.seen.length, posts.length]).toEqual([3, 2]);
      expect(w.outbox().checked.every((r) => r.processed)).toBe(true);
    },
  );

  it("ends a blind episode that began after an old closing time when the case closes with no history", async () => {
    const w = world();
    const posts: string[] = [];
    const more = { slack: slackTo(posts) };
    const blind = { status: "suspected", phase: "blind" } as const;
    const old = [{ case_id: SHA_A, at: evidence }];
    w.fill({ closed: old, blind_ended: old });
    // Its logs stopped after the last evidence, and that adds none.
    await scan(w, 0, blind, [candidate(at(-MINUTE_MS), "blinded")]);
    await w.sweep(w.mail, true, undefined, more);
    expect(w.rows()).toMatchObject([{ boundary: evidence }, { boundary: evidence }]);
    w.advance(HOUR_MS);
    await scan(w, HOUR_MS, { status: "closed", phase: "blind" });
    await w.sweep(w.mail, true, undefined, more);
    expect(w.outbox().blind_ended).toEqual([{ case_id: SHA_A, at: at(HOUR_MS) }]);
    w.advance(HOUR_MS);
    await scan(w, 2 * HOUR_MS, blind, [candidate(at(2 * HOUR_MS - MINUTE_MS), "blinded")]);
    for (let i = 0; i < 2; i++) await w.sweep(w.mail, true, undefined, more);
    expect([w.seen.length, posts.length]).toEqual([2, 2]);
  });

  it("alerts on an account that went blind again while a longer scan still judged the first time", async () => {
    const w = world();
    const posts: string[] = [];
    const more = { slack: slackTo(posts) };
    const blind = { status: "suspected", phase: "blind" } as const;
    w.advance(30 * MINUTE_MS);
    const long = await scan(w, 20 * MINUTE_MS, blind, [candidate(evidence, "blinded")]);
    await scan(w, 2 * MINUTE_MS, { status: "suspected", phase: "live" }, [], "log");
    const again = candidate(at(4 * MINUTE_MS), "blinded");
    const renewed = await scan(w, 5 * MINUTE_MS, blind, [again], "log");
    await scan(w, 6 * MINUTE_MS, blind, [again], "log");
    await w.sweep(w.mail, true, undefined, unreadable(posts));
    for (let i = 0; i < 3; i++) await w.sweep(w.mail, true, undefined, more);
    expect([w.seen.length, posts.length]).toEqual([2, 1]);
    expect(ofRun(w, long).map((r) => r.target)).toEqual([undefined]);
    const [email, post] = ofRun(w, renewed);
    expect([email, post]).toMatchObject([{ boundary: at(2 * MINUTE_MS) }, { notice_id: email?.id }]);
    expect(posts[0]).toContain(caseNoticeReference(email?.id ?? ""));
    expect(w.outbox().blind_ended).toEqual([{ case_id: SHA_A, at: at(2 * MINUTE_MS) }]);
    expect(w.outbox().checked.every((r) => r.processed)).toBe(true);
  });

  it("posts nothing late about a blind account when the sweep that reads its channels reads a shorter scan of it live", async () => {
    const w = world();
    const posts: string[] = [];
    const blind = { status: "suspected", phase: "blind" } as const;
    w.advance(30 * MINUTE_MS);
    await scan(w, 20 * MINUTE_MS, blind, [candidate(evidence, "blinded")]);
    await w.sweep(w.mail, true, undefined, unreadable(posts));
    await scan(w, 2 * MINUTE_MS, { status: "suspected", phase: "live" }, [], "log");
    for (let i = 0; i < 3; i++) await w.sweep(w.mail, true, undefined, { slack: slackTo(posts) });
    expect([w.seen.length, posts.length]).toEqual([1, 0]);
    expect(w.outbox().checked.every((r) => r.processed)).toBe(true);
  });

  it.each([false, true])(
    "posts nothing late about a blind account whose case closed (same sweep: %s)",
    async (same) => {
      const w = world();
      const posts: string[] = [];
      const blind = { status: "suspected", phase: "blind" } as const;
      await scan(w, 0, blind, [candidate(evidence, "blinded")]);
      await w.sweep(w.mail, true, undefined, unreadable(posts));
      w.advance(HOUR_MS);
      await scan(w, HOUR_MS, { status: "closed", phase: "blind" });
      if (!same) await w.sweep(w.mail, true, undefined, unreadable(posts));
      for (let i = 0; i < 3; i++) await w.sweep(w.mail, true, undefined, { slack: slackTo(posts) });
      expect([w.seen.length, posts.length]).toEqual([1, 0]);
      expect(w.outbox().checked.every((r) => r.processed)).toBe(true);
    },
  );
});
