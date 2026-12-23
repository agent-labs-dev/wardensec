import { describe, expect, it, vi } from "vitest";
import { AwsError } from "../../awslite/http.js";
import type { CheckAnswer } from "../../checks/catalogue.js";
import { BUCKET, fakeBucket, INSTANCE, silentLog } from "../../state/__fixtures__/fakes.js";
import { StateStore } from "../../state/s3.js";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { checksHtml, INSTALL_CHECK_ACTION, installCheckForm } from "../pages/install.js";
import { CHECK_WORDS } from "../words/install.js";
import { dumpViolations } from "../words/plain.js";
import {
  INSTALL_CHECK_RETENTION_DAYS,
  InstallCheckRecord,
  type InstallChecksStore,
  installCheckDir,
  MAX_INSTALL_CHECK_HISTORY,
  readInstallCheckHistory,
  readInstallCheckHistoryFor,
  writeInstallCheckRecord,
} from "./install-checks.js";

vi.mock("../words/install.js", async (original) => {
  const words = await original<typeof import("../words/install.js")>();
  return { ...words, CHECK_WORDS: { ...words.CHECK_WORDS, no_answer_short: "Check returned no answer" } };
});

const DNS_AT = "2026-10-22T09:00:00Z";
const DNS_ANSWER: CheckAnswer = {
  check: "dns_delegation",
  status: "done",
  source: "aws",
  at: "2026-10-22T09:00:00Z",
  items: [{ subject: "wardensec.example.com", status: "done", reason: "ns_match" }],
};

describe("install check history", () => {
  it("writes check results once, reads them newest first, and caps history at 20 per check", async () => {
    const bucket = fakeBucket();
    const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });

    for (let i = 0; i < MAX_INSTALL_CHECK_HISTORY + 3; i += 1) {
      const sec = String(i).padStart(2, "0");
      const at = `2026-10-22T09:00:${sec}Z`;
      const wrote = await writeInstallCheckRecord(store, {
        check: "dns_delegation",
        at,
        started_at: DNS_AT,
        answer: i === 22 ? null : { ...DNS_ANSWER, at },
        ...(i === 22 ? { failure: "denied" as const } : {}),
      });
      expect(wrote).toBe(true);
    }

    const rows = await readInstallCheckHistoryFor(store, "dns_delegation");
    expect(rows).toHaveLength(MAX_INSTALL_CHECK_HISTORY);
    expect(bucket.objects.size).toBe(MAX_INSTALL_CHECK_HISTORY);
    expect(rows.map((row) => row.sequence)).toEqual(Array.from({ length: 20 }, (_, i) => 22 - i));
    expect(rows[0]).toEqual(
      InstallCheckRecord.parse({
        check: "dns_delegation",
        at: "2026-10-22T09:00:22Z",
        sequence: 22,
        started_at: DNS_AT,
        answer: null,
        failure: "denied",
      }),
    );
    expect(rows[rows.length - 1]?.at).toBe("2026-10-22T09:00:03Z");

    const all = await readInstallCheckHistory(store);
    expect(all.dns_delegation).toHaveLength(MAX_INSTALL_CHECK_HISTORY);
    expect(all.org_trusted_access).toBeUndefined();
  });

  it.each([0, 20])(
    "repairs a malformed slot with %i completed checks without evicting a valid completion",
    async (count) => {
      const bucket = fakeBucket();
      const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
      const check = "dns_delegation";
      const time = (i: number) => new Date(Date.parse(DNS_AT) + i * 1000).toISOString();
      const report = vi.fn();
      const write = (i: number) => writeInstallCheckRecord(store, { check, at: time(i), answer: null }, report);
      for (let i = 0; i < count; i++) await write(i);
      const key = `${store.prefix}/console/install-checks/${check}/slot-17.json`;
      bucket.objects.set(key, Buffer.from("{"));
      const held = await store.getBytesWithEtag(key);
      const errors = vi.fn();
      const prior = await readInstallCheckHistory(store, 20, errors);
      expect(errors).toHaveBeenCalledWith(check, "invalid JSON", "slot-17.json");
      const html = checksHtml({
        intents: null,
        checkable: true,
        asked: null,
        history: prior,
        historyErrors: { [check]: "slot-17.json: invalid JSON" },
      });
      expect(html).toContain("slot-17.json: invalid JSON");
      expect(html.includes("data-check-history")).toBe(count > 0);
      if (count) expect(html).toContain(`data-check-at="${time(0)}"`);
      expect(prior[check]?.length ?? 0).toBe(Math.max(0, count - 1));
      expect(await write(20)).toBe(true);
      expect(bucket.puts.get(key)?.ifMatch).toBe(held?.etag);
      expect(report).toHaveBeenCalledWith(17);
      expect(bucket.getJson(key)).toMatchObject({ at: time(20) });
      if (count === 20) expect((await readInstallCheckHistoryFor(store, check)).map((r) => r.at)).toContain(time(0));
      for (let i = 21; i <= 40; i++) await write(i);
      expect((await readInstallCheckHistoryFor(store, check)).map((r) => r.at)).toEqual(
        Array.from({ length: 20 }, (_, i) => time(40 - i)),
      );
    },
  );

  it("returns the completed check while its history write is stalled", async () => {
    const h = await consoleHarness();
    const store = h.deps.store.state;
    h.deps.checks = () => Promise.resolve(DNS_ANSWER);
    let heldAt = 0;
    const write = store.putBytesConditional.bind(store);
    const held = vi.spyOn(store, "putBytesConditional").mockImplementation((key, ...args) => {
      if (!key.includes("/install-checks/")) return write(key, ...args);
      heldAt = performance.now();
      return new Promise(() => undefined);
    });
    const page = await h.post(ALICE, `${INSTALL_CHECK_ACTION}/dns_delegation`, {}, installCheckForm("dns_delegation"));
    expect(page.status).toBe(200);
    expect(page.body).toContain(CHECK_WORDS.status[DNS_ANSWER.status]);
    expect(performance.now() - heldAt).toBeLessThan(2000);
    expect(held.mock.calls.some(([key]) => key.includes("/install-checks/"))).toBe(true);
  });
  it("keeps a slow check as the newest when twenty checks finish while it runs", async () => {
    const h = await consoleHarness();
    const start = new Date(DNS_AT);
    h.clock.now = start;
    let announce: () => void = () => undefined;
    const entered = new Promise<void>((resolve) => {
      announce = resolve;
    });
    let finish: (answer: CheckAnswer) => void = () => undefined;
    const pending = new Promise<CheckAnswer>((resolve) => {
      finish = resolve;
    });
    h.deps.checks = () => {
      announce();
      return pending;
    };
    const slow = h.post(ALICE, `${INSTALL_CHECK_ACTION}/dns_delegation`, {}, installCheckForm("dns_delegation"));
    await entered;
    for (let i = 1; i <= 20; i++) {
      await writeInstallCheckRecord(h.deps.store.state, {
        check: "dns_delegation",
        answer: null,
        at: new Date(+start + i * 1000).toISOString(),
      });
    }
    h.clock.now = new Date(+start + 21000);
    finish(DNS_ANSWER);
    expect((await slow).status).toBe(200);
    const rows = await readInstallCheckHistoryFor(h.deps.store.state, "dns_delegation");
    expect(rows.map((row) => row.at)).toEqual(
      Array.from({ length: 20 }, (_, i) => new Date(+start + (21 - i) * 1000).toISOString()),
    );
    expect(rows[0]?.started_at).toBe(start.toISOString());
  });

  it("re-reads the oldest completion when concurrent finishers target the same slot", async () => {
    const bucket = fakeBucket();
    const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    const time = (i: number) => new Date(Date.parse(DNS_AT) + i * 1000).toISOString();
    const write = (i: number) => writeInstallCheckRecord(store, { at: time(i), answer: null, check: "dns_delegation" });
    for (let i = 19; i >= 0; i--) await write(i);
    const puts = vi.spyOn(store, "putBytesConditional");
    await Promise.all([write(21), write(20)]);
    expect(puts.mock.calls.length).toBeGreaterThan(2);
    expect(bucket.objects.size).toBe(20);
    expect((await readInstallCheckHistoryFor(store, "dns_delegation")).map((row) => row.at)).toEqual(
      Array.from({ length: 20 }, (_, i) => time(21 - i)),
    );
  });

  it("reads the newest records from the first page even when history spans multiple S3 listing pages", async () => {
    const objects = new Map<string, Uint8Array>();
    const pageSize = 25;
    let pagesRequested = 0;
    const store: InstallChecksStore = {
      prefix: `wardensec/${INSTANCE}`,
      listKeys(dir, opts) {
        const maxPages = opts?.maxPages ?? 1;
        if (dir === installCheckDir(`wardensec/${INSTANCE}`, "dns_delegation")) pagesRequested = maxPages;
        const matching = [...objects.keys()].filter((k) => k.startsWith(dir)).sort();
        const cap = maxPages * pageSize;
        return Promise.resolve({ keys: matching.slice(0, cap), complete: matching.length <= cap });
      },
      getBytes(key) {
        return Promise.resolve(objects.get(key) ?? null);
      },
    };

    const total = pageSize * 3;
    for (let i = 0; i < total; i += 1) {
      const at = new Date(Date.parse("2026-10-22T09:00:00Z") + i * 1_000).toISOString();
      const dir = installCheckDir(`wardensec/${INSTANCE}`, "dns_delegation");
      const inverted = String(99_999_999_999_999 - Date.parse(at)).padStart(14, "0");
      objects.set(
        `${dir}${inverted}-${at.replace(/:/g, "-")}.json`,
        Buffer.from(
          JSON.stringify({
            check: "dns_delegation",
            at,
            answer: { ...DNS_ANSWER, at },
          }),
        ),
      );
    }
    const unread = vi.fn();
    const rows = await readInstallCheckHistoryFor(store, "dns_delegation", MAX_INSTALL_CHECK_HISTORY, unread);
    expect(unread).toHaveBeenCalledWith("listing incomplete", "earlier history listing");
    await expect(readInstallCheckHistoryFor(store, "dns_delegation")).rejects.toThrow("read failed");
    expect(pagesRequested).toBe(1);
    expect(rows).toHaveLength(MAX_INSTALL_CHECK_HISTORY);
    expect(rows[0]?.at).toBe(new Date(Date.parse("2026-10-22T09:00:00Z") + (total - 1) * 1_000).toISOString());
    expect(rows[rows.length - 1]?.at).toBe(
      new Date(Date.parse("2026-10-22T09:00:00Z") + (total - MAX_INSTALL_CHECK_HISTORY) * 1_000).toISOString(),
    );
  });

  it("renders retention copy and no-answer words from install words", () => {
    const html = checksHtml({
      intents: null,
      checkable: true,
      asked: null,
      history: {
        dns_delegation: [
          InstallCheckRecord.parse({
            check: "dns_delegation",
            at: "2026-10-22T09:00:00Z",
            answer: null,
          }),
        ],
      },
    });
    expect(html).toContain(CHECK_WORDS.recent_checks(1, MAX_INSTALL_CHECK_HISTORY, INSTALL_CHECK_RETENTION_DAYS));
    expect(html).toContain(`the last ${MAX_INSTALL_CHECK_HISTORY} shown, kept ${INSTALL_CHECK_RETENTION_DAYS} days`);
    expect(html).toContain(CHECK_WORDS.no_answer_short);
  });

  it("persists results across subsequent checks and page reloads with time and failure kind", async () => {
    const h = await consoleHarness();
    h.clock.now = new Date("2026-10-22T09:00:00Z");
    h.deps.checks = (check) => {
      if (check === "dns_delegation") return Promise.resolve(DNS_ANSWER);
      return Promise.reject(new AwsError("lambda", "Invoke", "denied", 403, "AccessDeniedException", null));
    };

    const first = await h.post(ALICE, `${INSTALL_CHECK_ACTION}/dns_delegation`, {}, installCheckForm("dns_delegation"));
    expect(first.status).toBe(200);
    expect(first.body).toContain(CHECK_WORDS.status[DNS_ANSWER.status]);
    expect((await h.get(VIEWER, "/install/reference/checks")).body).toContain("data-check-history");

    h.clock.now = new Date("2026-10-22T09:05:00Z");
    const second = await h.post(
      ALICE,
      `${INSTALL_CHECK_ACTION}/org_trusted_access`,
      {},
      installCheckForm("org_trusted_access"),
    );
    expect(second.status).toBe(200);
    const dnsAfterSecond = second.body.match(/<tr data-check="dns_delegation">[\s\S]*?<\/tr>/)?.[0] ?? "";
    expect(dnsAfterSecond).toContain("Done");
    expect(dnsAfterSecond).toContain('data-check-at="2026-10-22T09:00:00.000Z"');
    const orgAfterSecond = second.body.match(/<tr data-check="org_trusted_access">[\s\S]*?<\/tr>/)?.[0] ?? "";
    expect(orgAfterSecond).toContain('data-check-failure="denied"');
    expect(orgAfterSecond).toContain("<code>denied</code>");

    const reloaded = await h.get(VIEWER, "/install/reference/checks");
    expect(reloaded.status).toBe(200);
    expect(reloaded.body).toContain('data-check-at="2026-10-22T09:00:00.000Z"');
    expect(reloaded.body).toContain('data-check-at="2026-10-22T09:05:00.000Z"');
    expect(reloaded.body).toContain('data-check-failure="denied"');
    expect(dumpViolations(reloaded.body)).toEqual([]);

    const older = checksHtml({ intents: null, checkable: true, asked: null });
    expect(older).not.toContain("data-check-history");
    expect(older).toContain("Not asked yet.");
  });
});

it.each(["earlier", "current"] as const)("keeps readable checks when the %s history listing fails", async (bad) => {
  const prefix = "wardensec/test";
  const check = "dns_delegation";
  const legacy = installCheckDir(prefix, check);
  const ring = `${prefix}/console/install-checks/${check}/`;
  const dir = bad === "earlier" ? ring : legacy;
  const key = dir + (bad === "earlier" ? "slot-0.json" : "20261022090000-legacy.json");
  const record = { check, at: DNS_AT, answer: DNS_ANSWER, ...(bad === "earlier" && { sequence: 0 }) };
  const warn = vi.fn();
  const rows = await readInstallCheckHistoryFor(
    {
      prefix,
      listKeys: (listed) =>
        listed === dir
          ? Promise.resolve({ keys: [key], complete: true })
          : Promise.reject(new Error("listing unavailable")),
      getBytes: async () => Buffer.from(JSON.stringify(record)),
    },
    check,
    20,
    warn,
  );
  expect(rows).toEqual([record]);
  expect(warn).toHaveBeenCalledWith("read failed", `${bad} history listing`);
});

it("shows a misplaced check record with its warning without using it as the latest result", async () => {
  const prefix = "wardensec/test";
  const check = "dns_delegation";
  const wrong = "org_trusted_access";
  const slot = "slot-0.json";
  const key = `${prefix}/console/install-checks/${check}/${slot}`;
  const warn = vi.fn();
  const rows = await readInstallCheckHistoryFor(
    {
      prefix,
      listKeys: async (dir) => ({ keys: key.startsWith(dir) ? [key] : [], complete: !key.startsWith(dir) }),
      getBytes: async () => Buffer.from(JSON.stringify({ check: wrong, at: DNS_AT, answer: null })),
    },
    check,
    20,
    warn,
  );
  expect(rows[0]?.check).toBe(wrong);
  expect(warn.mock.calls).toEqual([
    ["listing incomplete", "current history listing"],
    ["unexpected check", slot],
  ]);
  const html = checksHtml({
    intents: null,
    checkable: true,
    asked: null,
    history: { [check]: rows },
    historyErrors: { [check]: `${slot}: unexpected check` },
  });
  expect(html).toContain(`<strong>${CHECK_WORDS.titles[wrong]}</strong>`);
  expect(html).toContain(`${slot}: unexpected check`);
});

it.each(["record identity", "answer identity", "ring sequence"] as const)(
  "shares validation of %s between the ring reader and writer",
  async (defect) => {
    const bucket = fakeBucket();
    const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    const check = "dns_delegation";
    const wrong = "org_trusted_access";
    const time = (i: number) => new Date(Date.parse(DNS_AT) + i * 1000).toISOString();
    const input = { check, at: time(30), answer: null } as const;
    const answer = { check: wrong, status: "done", source: "aws", at: time(17), items: [] } as const;
    for (let i = 0; i < MAX_INSTALL_CHECK_HISTORY; i++) {
      const key = `${store.prefix}/console/install-checks/${check}/slot-${i}.json`;
      bucket.putJson(key, { check, at: time(i), sequence: i, answer: null });
    }
    const key = `${store.prefix}/console/install-checks/${check}/slot-17.json`;
    const stored = { check, at: time(17), sequence: 17, answer: null };
    bucket.putJson(
      key,
      defect === "record identity"
        ? { ...stored, check: wrong }
        : defect === "answer identity"
          ? { ...stored, answer: { ...answer, items: [] } }
          : { check, at: stored.at, answer: null },
    );
    const arrivals = vi.fn();
    await readInstallCheckHistoryFor(store, check, MAX_INSTALL_CHECK_HISTORY, arrivals);
    expect(arrivals).toHaveBeenCalledWith(
      defect === "ring sequence" ? "invalid fields" : "unexpected check",
      "slot-17.json",
    );
    if (defect === "answer identity") {
      await expect(writeInstallCheckRecord(store, { ...input, answer: { ...answer, items: [] } })).rejects.toThrow();
    }
    const malformed = vi.fn();
    await writeInstallCheckRecord(store, input, malformed);
    expect(malformed).toHaveBeenCalledWith(17);
    expect(bucket.getJson(key)).toMatchObject(input);
    expect((await readInstallCheckHistoryFor(store, check)).map((r) => r.at)).toContain(time(0));
  },
);

it("uses the oversized slot's ETag to save a new check without clearing readable neighbors", async () => {
  const bucket = fakeBucket();
  const store = new StateStore({
    s3: bucket.client,
    bucket: BUCKET,
    instance_id: INSTANCE,
    log: silentLog,
    max_object_bytes: 256 * 1024,
  });
  const check = "dns_delegation";
  const directory = `${store.prefix}/console/install-checks/${check}/`;
  const good = { check, at: DNS_AT, answer: DNS_ANSWER, sequence: 4 };
  bucket.putJson(`${directory}slot-0.json`, good);
  bucket.objects.set(`${directory}slot-1.json`, Buffer.alloc(256 * 1024 + 1));
  const report = vi.fn();
  const at = new Date(Date.parse(DNS_AT) + 1_000).toISOString();
  await expect(writeInstallCheckRecord(store, { check, at, answer: DNS_ANSWER }, report)).resolves.toBe(true);
  expect(report).toHaveBeenCalledWith(1);
  expect(bucket.getJson(`${directory}slot-0.json`)).toEqual(good);
  expect(bucket.getJson(`${directory}slot-1.json`)).toMatchObject({ at, sequence: 5 });
});

it("shows partial check history without promoting an earlier answer to the latest result", () => {
  const check = "dns_delegation";
  const html = checksHtml({
    checkable: true,
    intents: null,
    asked: null,
    history: { [check]: [InstallCheckRecord.parse({ check, at: DNS_AT, answer: DNS_ANSWER })] },
    historyErrors: { [check]: "current history listing page 2: read failed" },
  });
  expect(html).toContain("current history listing page 2: read failed");
  expect(html).toContain("data-check-history");
  expect(html).not.toContain('class="pill ok"');
});
