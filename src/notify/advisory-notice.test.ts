import { expect, it, vi } from "vitest";
import { MODEL_FOUND_CASE_WORDS } from "../model/case-index.js";
import { stateKeys } from "../model/manifest.js";
import { sha256Hex } from "../model/primitives.js";
import { ulid } from "../model/ulid.js";
import { BUCKET, fakeBucket, INSTANCE, silentLog } from "../state/__fixtures__/fakes.js";
import { StateStore } from "../state/s3.js";
import { frameMail } from "../witness/courier/mail.js";
import { AdvisoryNoticeOutbox, sweepAdvisoryNotices } from "./advisory-notice.js";
import { gateMail } from "./deliver.js";

it("reserves one attempt per run and retries an advisory without touching the baseline outbox", async () => {
  const now = Date.parse("2026-09-08T06:00:00Z");
  const bucket = fakeBucket();
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  const caseId = sha256Hex("advisory notice fixture");
  const publish = vi
    .fn<(subject: string, message: string) => Promise<void>>()
    .mockRejectedValueOnce(new Error("provider unavailable"))
    .mockResolvedValue(undefined);

  const sweep = (at: number, id = caseId) =>
    sweepAdvisoryNotices({
      store,
      run: ulid(at, new Uint8Array(10)),
      now: at,
      cases: [{ case: { case_id: id, origin: "model-found", status: "active_attack" } }],
      mail: {
        frame: (d) => frameMail(d, { install_seal: null }),
        gate: (mail, kind) => gateMail(mail, kind, { packs: [], canaries: [] }),
        publish,
      },
    });
  await sweep(now);
  await sweep(now, sha256Hex("another advisory notice fixture"));
  expect(publish).toHaveBeenCalledTimes(1);
  await sweep(now + 3_600_000);
  await sweep(now + 7_200_000);
  expect(publish).toHaveBeenCalledTimes(2);
  expect(publish.mock.calls[1]?.[0]).toContain("Model-found case");
  expect(publish.mock.calls[1]?.[1]).toContain(`/c/m-${caseId.slice(0, 8)}`);
  expect(publish.mock.calls[1]?.[1].replace(/\s+/g, " ")).toContain(MODEL_FOUND_CASE_WORDS);
  expect(bucket.objects.has(stateKeys.caseNoticeOutbox(store.scope))).toBe(false);
});

it.each(["idle", "retry", "legacy retry"] as const)(
  "lets an older full run claim a notice after an overlapping %s log run",
  async (logWork) => {
    const now = Date.parse("2026-09-08T06:00:00Z");
    const bucket = fakeBucket();
    const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    const key = stateKeys.advisoryNoticeOutbox(store.scope);
    const priorCase = sha256Hex("previous advisory");
    const newCase = sha256Hex("new full-run advisory");
    const publish = vi.fn<(subject: string, message: string) => Promise<void>>().mockResolvedValue(undefined);
    if (logWork !== "idle") publish.mockRejectedValueOnce(new Error("provider unavailable"));
    const sweep = (started: number, at: number, ids: readonly string[]) =>
      sweepAdvisoryNotices({
        store,
        run: ulid(started, new Uint8Array(10)),
        now: at,
        cases: ids.map((case_id) => ({ case: { case_id, origin: "model-found", status: "active_attack" } })),
        mail: {
          frame: (d) => frameMail(d, { install_seal: null }),
          gate: (mail, kind) => gateMail(mail, kind, { packs: [], canaries: [] }),
          publish,
        },
      });

    await sweep(now, now, [priorCase]);
    if (logWork === "legacy retry") {
      const { rows } = AdvisoryNoticeOutbox.parse(bucket.getJson(key));
      bucket.putJson(key, { last_run: ulid(now, new Uint8Array(10)), rows });
      await sweep(now, now, [sha256Hex("already claimed before the upgrade")]);
      expect(publish).toHaveBeenCalledTimes(1);
    }
    const beforeLog = bucket.objects.get(key);
    expect(beforeLog).toBeDefined();
    const fullStart = now + 3_600_000;
    const logStart = fullStart + 60_000;
    await sweep(logStart, logStart, []);
    const afterLog = bucket.objects.get(key);

    const fullFinish = logStart + 60_000;
    await sweep(fullStart, fullFinish, [newCase, sha256Hex("a burst's extra advisory")]);
    const deliveries = logWork === "idle" ? 2 : 3;
    expect(publish).toHaveBeenCalledTimes(deliveries);
    expect(publish.mock.lastCall?.[1]).toContain(`/c/m-${newCase.slice(0, 8)}`);
    if (logWork === "idle") expect(afterLog).toBe(beforeLog);
    await sweep(fullStart, fullFinish, [sha256Hex("another advisory from the same run")]);
    await sweep(fullFinish + 60_000, fullFinish + 60_000, []);
    expect(publish).toHaveBeenCalledTimes(deliveries);
  },
);
