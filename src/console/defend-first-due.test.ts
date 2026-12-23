import { describe, expect, it } from "vitest";
import type { FoldState } from "../authority/kernel/fold.js";
import { statePrefix } from "../model/manifest.js";
import { DEFEND_DEPLOY_WINDOW_MS } from "../selfcheck/defend-deploying.js";
import { BUCKET, fakeBucket, INSTANCE, silentLog } from "../state/__fixtures__/fakes.js";
import { StateStore } from "../state/s3.js";
import { HEARTBEAT_REL, heartbeatBytes } from "../verifier/heartbeat.js";
import { probeKey } from "../verifier/tick.js";
import { defendFirstDue, stateReports } from "./defend-first-due.js";

// When Defend's first self-check is due: no report since it came on (no heartbeat, no hourly probe), and the deployment
// window from then still open. An applied defend.enable dates it by its own effect; a choice the first signature carried, by that signature.

const NOW = Date.parse("2026-11-13T16:27:00Z");
const GENESIS = Date.parse("2026-11-13T16:10:16Z");
const SHA = "a".repeat(64);
const fold = (on: { since_ms: number | null } | null): FoldState =>
  ({ defend: { on }, install: { genesis_body_sha256: SHA } }) as never;
const reads = (heartbeat: boolean, created: string | null = new Date(GENESIS).toISOString()) => ({
  reportedAt: async () => (heartbeat ? NOW : null),
  body: async (sha: string) => (sha === SHA && created !== null ? JSON.stringify({ created }) : null),
});

describe("when Defend's first self-check is due", () => {
  it("is the first signature's time and the window, for a choice the first signature carried", async () => {
    expect(await defendFirstDue(fold({ since_ms: null }), reads(false), NOW)).toBe(GENESIS + DEFEND_DEPLOY_WINDOW_MS);
  });

  it("is an applied enable's own time and the window", async () => {
    const at = NOW - 60_000;
    expect(await defendFirstDue(fold({ since_ms: at }), reads(false), NOW)).toBe(at + DEFEND_DEPLOY_WINDOW_MS);
  });

  it("is nothing once a heartbeat exists, with Defend off, or once the window has passed", async () => {
    expect(await defendFirstDue(fold({ since_ms: null }), reads(true), NOW)).toBeNull();
    expect(await defendFirstDue(fold(null), reads(false), NOW)).toBeNull();
    const due = GENESIS + DEFEND_DEPLOY_WINDOW_MS;
    expect(await defendFirstDue(fold({ since_ms: null }), reads(false), due - 1)).toBe(due);
    expect(await defendFirstDue(fold({ since_ms: null }), reads(false), due)).toBeNull();
  });

  it("is nothing when the first signature's time cannot be read", async () => {
    expect(await defendFirstDue(fold({ since_ms: null }), reads(false, null), NOW)).toBeNull();
    const unsigned = { defend: { on: { since_ms: null } } } as never;
    expect(await defendFirstDue(unsigned, reads(false), NOW)).toBeNull();
    expect(await defendFirstDue(fold({ since_ms: null }), reads(false, "not a time"), NOW)).toBeNull();
  });

  it("counts the verifier's heartbeat or an hourly probe written since Defend came on as a report, at its own time", async () => {
    const bucket = fakeBucket();
    const state = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    const root = `${statePrefix(state.scope)}/`;
    expect(await stateReports(state).reportedAt(NOW)).toBeNull();
    expect(await defendFirstDue(fold({ since_ms: NOW }), stateReports(state), NOW)).toBe(NOW + DEFEND_DEPLOY_WINDOW_MS);
    const probe = `${root}${probeKey(NOW + 5 * 60_000)}`;
    bucket.objects.set(probe, Buffer.from("{}"));
    bucket.lastModified.set(probe, NOW + 5 * 60_000);
    expect(await stateReports(state).reportedAt(NOW)).toBe(NOW + 5 * 60_000);
    expect(await defendFirstDue(fold({ since_ms: NOW }), stateReports(state), NOW + 6 * 60_000)).toBeNull();
    bucket.objects.clear();
    const beat = `${root}${HEARTBEAT_REL}`;
    bucket.objects.set(beat, heartbeatBytes("1.0.0"));
    bucket.lastModified.set(beat, NOW + 60_000);
    expect(await stateReports(state).reportedAt(NOW)).toBe(NOW + 60_000);
  });

  it("does not count a probe from before Defend came on: Defend switched off and on again is set up again", async () => {
    const bucket = fakeBucket();
    const state = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    const root = `${statePrefix(state.scope)}/`;
    for (const back of [3 * 86_400_000, 2 * 3_600_000, 10 * 60_000]) {
      const old = `${root}${probeKey(NOW - back)}`;
      bucket.objects.set(old, Buffer.from("{}"));
      bucket.lastModified.set(old, NOW - back);
    }
    expect(await defendFirstDue(fold({ since_ms: NOW }), stateReports(state), NOW)).toBe(NOW + DEFEND_DEPLOY_WINDOW_MS);
  });
});
