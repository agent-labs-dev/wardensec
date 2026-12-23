import { describe, expect, it } from "vitest";
import { stateKeys } from "../model/index.js";
import { escHtml } from "../render/dashboard.js";
import { attackedEstate, LIVE_INSTANCE } from "../run/__fixtures__/live-runs.js";
import { BUCKET, silentLog } from "../state/__fixtures__/fakes.js";
import { StateStore } from "../state/s3.js";
import { consoleHarness, VIEWER } from "./__fixtures__/signing.js";
import { readLive, UNREAD_WORDS } from "./live-read.js";
import type { LiveSnapshot } from "./model/cases.js";

// The record state's words for a finished scan whose record of cases has not arrived (model/live-state.ts).
const NOT_PUBLISHED = "did not publish its record of cases, so Warden cannot yet say whether it opened a case";

// (wiring audit 2, D2): the console draws the cases, the Agents page and the triage drill-down from the snapshot a
// fixture run wrote into the bucket, through the strict seam. The source here is the bucket's object as it stands; the
// production source over it is (src/console/live-source.ts).

function bucketSource(bucket: { objects: Map<string, Uint8Array> }) {
  const key = stateKeys.liveSnapshot(LIVE_INSTANCE);
  const bytes = () => bucket.objects.get(key);
  return {
    version: () => Promise.resolve(String(bytes()?.byteLength ?? 0)),
    snapshot: (): Promise<LiveSnapshot | null> => {
      const b = bytes();
      return Promise.resolve(b === undefined ? null : (JSON.parse(Buffer.from(b).toString("utf8")) as LiveSnapshot));
    },
  };
}

describe("the console on the fixture bucket", () => {
  it("draws a case page, the Agents page and the triage drill-down from the written snapshot", async () => {
    const { estate, attacked } = await attackedEstate({ agents: true });
    const state = new StateStore({
      s3: estate.bucket.client,
      bucket: BUCKET,
      instance_id: LIVE_INSTANCE,
      log: silentLog,
    });
    const board = await state.getFindings(attacked.run_id);
    const h = await consoleHarness(board?.findings ?? [], { bucket: estate.bucket });
    h.deps.live = bucketSource(estate.bucket);

    const read = await readLive({ deps: h.deps });
    expect(read.kind).toBe("ok");
    const snap = read.kind === "ok" ? read.snap : null;
    const attack = snap?.cases.find((c) => c.status === "active_attack");
    expect(attack).toBeDefined();

    const list = await h.get(VIEWER, "/cases");
    expect(list.status).toBe(200);
    expect(list.body).toContain(`href="/c/${attack?.case_id}"`);
    expect(list.body).not.toContain(NOT_PUBLISHED);

    const page = await h.get(VIEWER, `/c/${attack?.case_id}`);
    expect(page.status).toBe(200);
    expect(page.body).toContain("Attack in progress");
    // An estate name is drawn quarantined, never as markup.
    expect(page.body).toMatch(/‹[^›<]+›/);
    expect(page.body).not.toContain(NOT_PUBLISHED);

    const agents = await h.get(VIEWER, "/agents");
    expect(agents.status).toBe(200);
    expect(agents.body).toContain(attacked.run_id);
    expect(agents.body).not.toContain(NOT_PUBLISHED);

    // The triage drill-down: a finding the agents' triage called is drawn with its call's words.
    const called = snap?.triage?.[0]?.finding_ids[0];
    expect(called).toBeDefined();
    const findings = await h.get(VIEWER, "/findings?view=all");
    expect(findings.status).toBe(200);
    expect(findings.body).toContain("needs a look");
  }, 60_000);

  it("says the honest words with no snapshot yet, and unread for one the seam refuses", async () => {
    const { estate } = await attackedEstate();
    const h = await consoleHarness([], { bucket: estate.bucket });
    const key = stateKeys.liveSnapshot(LIVE_INSTANCE);
    const good = estate.bucket.objects.get(key) as Uint8Array;
    h.deps.live = bucketSource(estate.bucket);

    estate.bucket.objects.delete(key);
    expect((await readLive({ deps: h.deps })).kind).toBe("none");
    const none = await h.get(VIEWER, "/cases");
    expect(none.body).toContain(NOT_PUBLISHED);
    // The not-running words never say there are no cases: a run may have decided and mailed one.
    expect(NOT_PUBLISHED).not.toMatch(/there are no cases|no cases, plans/);

    const forged = JSON.parse(Buffer.from(good).toString("utf8")) as Record<string, unknown>;
    estate.bucket.objects.set(key, new Uint8Array(Buffer.from(JSON.stringify({ ...forged, said: "all quiet" }))));
    expect((await readLive({ deps: h.deps })).kind).toBe("unread");
    expect((await h.get(VIEWER, "/cases")).body).toContain(escHtml(UNREAD_WORDS));
  }, 60_000);
});
