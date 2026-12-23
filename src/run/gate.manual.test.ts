import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { ALB_KID, albToken } from "../console/__fixtures__/alb.js";
import { ALICE, consoleHarness, enrolFields, SIGN_HOST, subFor } from "../console/__fixtures__/signing.js";
import { registerFormFor } from "../console/review.js";
import type { LoadedConfig, OperatorsFile, ScanConfig } from "../model/config.js";
import { WardenConfig } from "../model/config.js";
import { stateKeys } from "../model/manifest.js";
import type { RunRequest } from "../model/run-request.js";
import { ulid } from "../model/ulid.js";
import { canonical } from "../policy/canonical.js";
import { appendEnrolment, enrolmentBodyHash } from "../policy/enrolments.js";
import { runRequestBodyHash } from "../policy/run-requests.js";
import { fakeRegistrar, testAuthenticator } from "../signer/__fixtures__/browser.js";
import { BUCKET, fakeBucket, INSTANCE, silentLog } from "../state/__fixtures__/fakes.js";
import { StateStore } from "../state/s3.js";
import { evaluateGate, type GateDeps } from "./gate.js";
import { defaultSchedule } from "./schedule.js";

// "Run a scan now", from the scanner's side. The console writes a signed request under console/runs/ and the next tick
// reads it. Nothing the console wrote is believed: the same WebAuthn verification the decision ledger takes, the same
// operators file, the same signer hostname — and the limits that bound it are read from the git-managed ConfigMap, so
// a compromised console cannot raise them.

const SIGNING = "sign.wardensec.example.com";
const NOW = "2026-09-12T12:00:00Z";
const alice = testAuthenticator("alice@example.com", SIGNING);
const mallory = testAuthenticator("mallory@example.com", SIGNING);

const OPERATORS = {
  operators: [{ email: alice.email, credentials: [alice.credential] }],
  approvals: { critical_suppress: 1, accept_class: 1, overlay: 1 },
} as unknown as OperatorsFile;

function loaded(over: Partial<ScanConfig> = {}): LoadedConfig {
  const config = WardenConfig.parse({
    instance_id: INSTANCE,
    state: { bucket: BUCKET },
    admission: { managers: ["system:serviceaccount:argocd:argocd-application-controller"] },
    // signing_hostname is read whether or not the console is on: it is the relying party every signature is bound to.
    console: { signing_hostname: SIGNING },
    scan: over,
  });
  return { config, operators: OPERATORS } as unknown as LoadedConfig;
}

function deps(bucket: ReturnType<typeof fakeBucket>, at = NOW, over: Partial<GateDeps> = {}): GateDeps {
  const now = new Date(at);
  return {
    config: loaded(),
    // the schedule the fold sets; the release's defaults (the gap and the day's limit included).
    schedule: defaultSchedule("ledger"),
    store: new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog }),
    run_id: ulid(now.getTime(), new Uint8Array(10).fill(7)),
    now,
    log: silentLog,
    hostname: "wardensec-29200680-abcde",
    ...over,
  };
}

// A request as the console writes it: the body the passkey signed, with the assertion beside it.
function request(
  signer: typeof alice,
  over: Partial<{ created: string; not_after: string; instance_id: string; actor: string; send_test: string }> = {},
): { id: string; object: RunRequest } {
  const body = {
    v: 1 as const,
    kind: "run" as const,
    instance_id: over.instance_id ?? INSTANCE,
    created: over.created ?? "2026-09-12T11:58:00.000Z",
    not_after: over.not_after ?? "2026-09-12T12:08:00.000Z",
    actor: over.actor ?? signer.email,
    nonce: "q2Jk0x9vW3lN8sRt5yUe1A",
    note: "checking the new bucket policy",
    ...(over.send_test === undefined ? {} : { send_test: over.send_test }),
  };
  return {
    id: ulid(Date.parse(body.created), new Uint8Array(10).fill(1)),
    object: { ...body, sig: signer.sign(runRequestBodyHash(body)) },
  };
}

// A scheduled run that already answered today's grid point, so only the manual path is left to test.
function scheduledRunAt(bucket: ReturnType<typeof fakeBucket>, at: string): string {
  const runId = ulid(Date.parse(at), new Uint8Array(10).fill(3));
  bucket.putJson(stateKeys.runStart(INSTANCE, runId), { v: 1, run_id: runId });
  bucket.putJson(stateKeys.manifest(INSTANCE, runId), { run_id: runId });
  return runId;
}

function write(bucket: ReturnType<typeof fakeBucket>, r: { id: string; object: RunRequest }): void {
  bucket.objects.set(stateKeys.consoleRun(INSTANCE, r.id), new Uint8Array(Buffer.from(canonical(r.object), "utf8")));
}

describe("a signed request that a scan start now", () => {
  // The passkeys most operators hold are the ones they registered through the console, which live in the credential
  // ledger and nowhere in the operators file. A gate that read the file alone would refuse every such request as
  // unknown_credential while the same passkey's decisions verify.
  it("accepts a request signed by a passkey the console enrolled, which the file does not list", async () => {
    const h = await consoleHarness(undefined, { edge: true, credentials: { [ALICE]: [] } });
    const device = fakeRegistrar(-7, SIGN_HOST);
    const { fields, challenge } = await enrolFields(device, { actor: ALICE, first: true, label: "Phone" });
    const enrolled = await h.post("alice@example.com", "/passkeys/register", fields, registerFormFor(challenge));
    expect(enrolled.status).toBe(303);
    const created = new Date(h.clock.now.getTime() - 60_000).toISOString();
    const notAfter = new Date(h.clock.now.getTime() + 9 * 60_000).toISOString();
    // Today's grid point is already answered, so only the manual path is left, as in every test above.
    scheduledRunAt(h.bucket, `${h.clock.now.toISOString().slice(0, 10)}T06:00:30Z`);
    const body = {
      v: 1 as const,
      kind: "run" as const,
      instance_id: INSTANCE,
      created,
      not_after: notAfter,
      actor: ALICE,
      nonce: "q2Jk0x9vW3lN8sRt5yUe1A",
      note: "checking the new bucket policy",
    };
    const r = {
      id: ulid(Date.parse(created), new Uint8Array(10).fill(1)),
      object: { ...body, sig: device.sign(runRequestBodyHash(body)) },
    };
    write(h.bucket, r);
    const d: GateDeps = {
      config: h.deps.config,
      schedule: defaultSchedule("ledger"),
      store: h.state,
      run_id: ulid(h.clock.now.getTime(), new Uint8Array(10).fill(7)),
      now: h.clock.now,
      log: silentLog,
      hostname: "wardensec-29200680-abcde",
      alb_keys: h.deps.identity.albKeys ?? null,
    };
    expect(await evaluateGate(d)).toMatchObject({ run: true, trigger: "manual", request_id: r.id });

    // Without a trusted ALB key resolver, the gate fails closed on a first-enrolled passkey.
    const r2 = {
      id: ulid(Date.parse(created) + 1_000, new Uint8Array(10).fill(2)),
      object: {
        ...body,
        nonce: "z9Lk0x9vW3lN8sRt5yUe2B",
        sig: device.sign(runRequestBodyHash({ ...body, nonce: "z9Lk0x9vW3lN8sRt5yUe2B" })),
      },
    };
    write(h.bucket, r2);
    expect(await evaluateGate({ ...d, alb_keys: null })).toMatchObject({ run: false });
    expect(h.bucket.getJson(stateKeys.runRequested(INSTANCE, r2.id))).toMatchObject({
      verdict: "refused",
      why: "unknown_credential",
    });
  });

  it("refuses a run request backed by an attacker-forged edge_identity.key_pem enrolment", async () => {
    const h = await consoleHarness(undefined, { edge: true, credentials: { [ALICE]: [] } });
    const attackerAlb = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const attackerDevice = fakeRegistrar(-7, SIGN_HOST);
    const { body: enrolBody } = await enrolFields(attackerDevice, { actor: ALICE, first: true });
    await appendEnrolment(
      h.state,
      {
        body: enrolBody,
        sig: { credential: attackerDevice.sign(enrolmentBodyHash(enrolBody)) },
        edge_identity: {
          provider: "alb-cognito",
          token: albToken({
            key: attackerAlb.privateKey,
            header: { kid: ALB_KID },
            claims: { sub: subFor(ALICE), email: ALICE, email_verified: "true" },
          }),
          kid: ALB_KID,
          key_pem: attackerAlb.publicKey.export({ type: "spki", format: "pem" }).toString(),
        },
      },
      () => "E-01J9Q700000000000000000001",
    );
    scheduledRunAt(h.bucket, `${h.clock.now.toISOString().slice(0, 10)}T06:00:30Z`);
    const created = new Date(h.clock.now.getTime() - 60_000).toISOString();
    const body = {
      v: 1 as const,
      kind: "run" as const,
      instance_id: INSTANCE,
      created,
      not_after: new Date(h.clock.now.getTime() + 9 * 60_000).toISOString(),
      actor: ALICE,
      nonce: "f0rg3d0x9vW3lN8sRt5yUe",
      note: "forged run",
    };
    const r = {
      id: ulid(Date.parse(created), new Uint8Array(10).fill(5)),
      object: { ...body, sig: attackerDevice.sign(runRequestBodyHash(body)) },
    };
    write(h.bucket, r);
    const d: GateDeps = {
      config: h.deps.config,
      schedule: defaultSchedule("ledger"),
      store: h.state,
      run_id: ulid(h.clock.now.getTime(), new Uint8Array(10).fill(7)),
      now: h.clock.now,
      log: silentLog,
      hostname: "wardensec-29200680-abcde",
      alb_keys: h.deps.identity.albKeys ?? null,
    };
    expect(await evaluateGate(d)).toMatchObject({ run: false });
    expect(h.bucket.getJson(stateKeys.runRequested(INSTANCE, r.id))).toMatchObject({
      verdict: "refused",
      why: "unknown_credential",
    });
  });

  it("refuses a signed request replayed under a different ULID, both across ticks and within the same tick", async () => {
    const bucket = fakeBucket();
    scheduledRunAt(bucket, "2026-09-12T06:00:30Z");
    const r = request(alice);
    const replaySameTick = {
      id: ulid(Date.parse(r.object.created) + 1_000, new Uint8Array(10).fill(8)),
      object: r.object,
    };
    const replayNextTick = {
      id: ulid(Date.parse(r.object.created) + 2_000, new Uint8Array(10).fill(9)),
      object: r.object,
    };
    write(bucket, r);
    write(bucket, replaySameTick);

    // First tick accepts the first ULID.
    const first = await evaluateGate(deps(bucket, NOW));
    expect(first).toMatchObject({ run: true, trigger: "manual", request_id: r.id });

    // Second tick (plus a third ULID carrying the exact same signed body_hash) refuses both duplicates as replay.
    write(bucket, replayNextTick);
    const second = await evaluateGate(deps(bucket, "2026-09-12T12:02:00Z"));
    expect(second).toMatchObject({ run: false, reason: "not_due" });
    const bodyHash = runRequestBodyHash(r.object);
    expect(bucket.getJson(stateKeys.runRequested(INSTANCE, replaySameTick.id))).toMatchObject({
      verdict: "refused",
      why: "replay",
      body_hash: bodyHash,
    });
    expect(bucket.getJson(stateKeys.runRequested(INSTANCE, replayNextTick.id))).toMatchObject({
      verdict: "refused",
      why: "replay",
      body_hash: bodyHash,
    });
  });

  it("takes a waiting request before a tick's trigger asked ahead of an hourly item that is not due", async () => {
    const bucket = fakeBucket();
    scheduledRunAt(bucket, "2026-09-12T06:00:30Z");
    const r = request(alice);
    write(bucket, r);
    const trigger = { mark: Date.parse("2026-09-12T11:55:00Z"), last_triggered_mark: null, ahead: true };
    expect(await evaluateGate(deps(bucket, NOW, { trigger }))).toMatchObject({
      run: true,
      trigger: "manual",
      request_id: r.id,
    });
  });

  // an install ships no operators file; genesis made the founder's passkey in the authority roster alone, and the
  // gate takes the roster's signing keys from its own fold.
  it("accepts a request signed by a roster key with no operators file, and refuses it without the roster", async () => {
    const noFile = { ...loaded(), operators: undefined } as unknown as LoadedConfig;
    const bucket = fakeBucket();
    scheduledRunAt(bucket, "2026-09-12T06:00:30Z");
    const r = request(alice);
    write(bucket, r);
    const roster = deps(bucket, NOW, { config: noFile, keeper_keys: [alice.credential] });
    expect(await evaluateGate(roster)).toMatchObject({ run: true, trigger: "manual", request_id: r.id });

    const bare = fakeBucket();
    scheduledRunAt(bare, "2026-09-12T06:00:30Z");
    write(bare, r);
    expect(await evaluateGate(deps(bare, NOW, { config: noFile, keeper_keys: [mallory.credential] }))).toMatchObject({
      run: false,
    });
    expect(bare.getJson(stateKeys.runRequested(INSTANCE, r.id))).toMatchObject({
      verdict: "refused",
      why: "not_operator",
    });
  });

  it("starts the run this tick is already in, and records the acceptance under the request's own id", async () => {
    const bucket = fakeBucket();
    scheduledRunAt(bucket, "2026-09-12T06:00:30Z");
    const r = request(alice);
    write(bucket, r);
    const d = deps(bucket);
    expect(await evaluateGate(d)).toMatchObject({ run: true, trigger: "manual", request_id: r.id });
    expect(bucket.getJson(stateKeys.runRequested(INSTANCE, r.id))).toMatchObject({
      v: 1,
      request_id: r.id,
      verdict: "accepted",
      run_id: d.run_id,
    });
  });

  // a signed Send test names one channel; the verdict passes that id, and nothing else of the request, to the run.
  it("passes a signed Send test's channel id to the run it starts", async () => {
    const bucket = fakeBucket();
    scheduledRunAt(bucket, "2026-09-12T06:00:30Z");
    const r = request(alice, { send_test: "C-0a1b2c3d" });
    write(bucket, r);
    expect(await evaluateGate(deps(bucket))).toMatchObject({ run: true, trigger: "manual", send_test: "C-0a1b2c3d" });
    const plain = fakeBucket();
    scheduledRunAt(plain, "2026-09-12T06:00:30Z");
    write(plain, request(alice));
    expect(await evaluateGate(deps(plain))).not.toHaveProperty("send_test");
  });

  // The consumption record is the replay guard and the double-start guard at once: the second tick to reach the same
  // request loses the If-None-Match and takes nothing.
  it("is taken exactly once, however many ticks reach it", async () => {
    const bucket = fakeBucket();
    scheduledRunAt(bucket, "2026-09-12T06:00:30Z");
    const r = request(alice);
    write(bucket, r);
    const first = await evaluateGate(deps(bucket));
    expect(first.run).toBe(true);
    // A second tick two minutes later, with its own run id: the verdict is already there and it takes nothing.
    const second = await evaluateGate(deps(bucket, "2026-09-12T12:02:00Z"));
    expect(second).toMatchObject({ run: false, reason: "not_due" });
    expect(bucket.getJson(stateKeys.runRequested(INSTANCE, r.id))).toMatchObject({ verdict: "accepted" });
  });

  it("refuses a signature that does not verify, records why, and never reads it again", async () => {
    const bucket = fakeBucket();
    scheduledRunAt(bucket, "2026-09-12T06:00:30Z");
    // Mallory is not an operator; her signature is perfectly valid and counts for nothing.
    const r = request(mallory);
    write(bucket, r);
    expect(await evaluateGate(deps(bucket))).toMatchObject({ run: false, reason: "not_due" });
    expect(bucket.getJson(stateKeys.runRequested(INSTANCE, r.id))).toMatchObject({
      verdict: "refused",
      why: "not_operator",
    });
  });

  it("refuses a body signed for another instance, so a staging request starts nothing in production", async () => {
    const bucket = fakeBucket();
    scheduledRunAt(bucket, "2026-09-12T06:00:30Z");
    const r = request(alice, { instance_id: "wardensec-staging" });
    write(bucket, r);
    expect((await evaluateGate(deps(bucket))).run).toBe(false);
    expect(bucket.getJson(stateKeys.runRequested(INSTANCE, r.id))).toMatchObject({
      verdict: "refused",
      why: "foreign_instance",
    });
  });

  it("records a captured request as expired rather than taking it late", async () => {
    const bucket = fakeBucket();
    scheduledRunAt(bucket, "2026-09-12T06:00:30Z");
    const r = request(alice);
    write(bucket, r);
    // Its signed window closed at 12:08: a check after that does not take it, whatever tick it was signed for.
    expect((await evaluateGate(deps(bucket, "2026-09-12T12:08:00Z"))).run).toBe(false);
    expect(bucket.getJson(stateKeys.runRequested(INSTANCE, r.id))).toMatchObject({ verdict: "expired" });
    // Long past that the key itself falls out of the bounded window and is not read at all, which is the same answer
    // from the other direction: a request nobody took is a request that started nothing.
    const stale = fakeBucket();
    scheduledRunAt(stale, "2026-09-12T06:00:30Z");
    write(stale, r);
    expect((await evaluateGate(deps(stale, "2026-09-12T13:00:00Z"))).run).toBe(false);
    expect(stale.objects.has(stateKeys.runRequested(INSTANCE, r.id))).toBe(false);
  });

  // signed 10:15:35 just after the 10:15 tick; the 10:30 check was scheduled-due, started a scheduled run
  // and never read the request, which the next check recorded as expired. The scan the check starts anyway answers it.
  it("answers a request with the scheduled scan its check starts", async () => {
    const bucket = fakeBucket();
    scheduledRunAt(bucket, "2026-11-07T10:15:00Z");
    const r = request(alice, {
      created: "2026-11-07T10:15:35.000Z",
      not_after: "2026-11-07T10:45:35.000Z",
      send_test: "C-0a1b2c3d",
    });
    write(bucket, r);
    // A daily schedule with its grid point at 10:30, so that check is scheduled-due.
    const schedule = { ...defaultSchedule("ledger"), interval_seconds: 86_400, anchor_utc: "10:30" };
    const d = deps(bucket, "2026-11-07T10:30:14.495Z", { schedule });
    expect(await evaluateGate(d)).toMatchObject({
      run: true,
      trigger: "scheduled",
      due_at: "2026-11-07T10:30:00.000Z",
      request_id: r.id,
      send_test: "C-0a1b2c3d",
    });
    expect(bucket.getJson(stateKeys.runRequested(INSTANCE, r.id))).toMatchObject({
      verdict: "accepted",
      run_id: d.run_id,
      served_by: "scheduled",
    });
    // The next check, once that run's marker is written, finds it answered and expires nothing.
    bucket.putJson(stateKeys.runStart(INSTANCE, d.run_id), { v: 1, run_id: d.run_id });
    expect(await evaluateGate(deps(bucket, "2026-11-07T10:45:14Z", { schedule }))).toMatchObject({ run: false });
    expect(bucket.getJson(stateKeys.runRequested(INSTANCE, r.id))).toMatchObject({ verdict: "accepted" });
  });

  it.each(["truncated", "over limit", "missing"])("holds manual runs on a %s verdict listing", async (kind) => {
    const bucket = fakeBucket();
    scheduledRunAt(bucket, "2026-09-12T06:00:30Z");
    const d = deps(bucket);
    const candidate = request(alice);
    write(bucket, candidate);
    const ids = Array.from({ length: kind === "over limit" ? 65 : 1 }, (_, i) =>
      ulid(Date.parse(NOW) - i, new Uint8Array(10)),
    );
    vi.spyOn(d.store, "listRunRequestRecords").mockResolvedValue({ ids, truncated: kind === "truncated" });
    expect(await evaluateGate(d)).toMatchObject({ run: false, reason: "manual_blocked" });
    expect(bucket.getJson(stateKeys.runRequested(INSTANCE, candidate.id))).toMatchObject({
      verdict: "refused",
      why: "uncounted",
    });
  });

  it("does not count a request a scheduled scan answered against the day's manual limit", async () => {
    const bucket = fakeBucket();
    scheduledRunAt(bucket, "2026-09-12T06:00:30Z");
    for (let i = 0; i < 6; i += 1) {
      const at = Date.parse("2026-09-12T07:00:00Z") + i * 60_000;
      const id = ulid(at, new Uint8Array(10).fill(2));
      bucket.putJson(stateKeys.runRequested(INSTANCE, id), {
        v: 1,
        request_id: id,
        instance_id: INSTANCE,
        verdict: "accepted",
        decided: new Date(at).toISOString(),
        run_id: ulid(at, new Uint8Array(10).fill(4)),
        served_by: "scheduled",
      });
    }
    const r = request(alice);
    write(bucket, r);
    expect(await evaluateGate(deps(bucket))).toMatchObject({ run: true, trigger: "manual", request_id: r.id });
  });

  it("consumes an object that is not a request at all, so a console writing rubbish costs one read", async () => {
    const bucket = fakeBucket();
    scheduledRunAt(bucket, "2026-09-12T06:00:30Z");
    const id = ulid(Date.parse("2026-09-12T11:58:00Z"), new Uint8Array(10).fill(1));
    bucket.putJson(stateKeys.consoleRun(INSTANCE, id), { not: "a request" });
    expect((await evaluateGate(deps(bucket))).run).toBe(false);
    expect(bucket.getJson(stateKeys.runRequested(INSTANCE, id))).toMatchObject({
      verdict: "refused",
      why: "malformed",
    });
  });

  // The minimum gap is enforced in the scanner from the git-managed ConfigMap, so a compromised console cannot raise it.
  // The check that holds a good request answers it as not taken rather than leave it to lapse behind the gap, which
  // outlasts the next check.
  it("answers a request the minimum gap holds as not taken, at the check that read it", async () => {
    const bucket = fakeBucket();
    scheduledRunAt(bucket, "2026-09-12T11:50:00Z");
    const r = request(alice);
    write(bucket, r);
    const blocked = await evaluateGate(deps(bucket));
    expect(blocked).toMatchObject({ run: false, reason: "manual_blocked", blocked_until: "2026-09-12T12:20:00.000Z" });
    expect(bucket.getJson(stateKeys.runRequested(INSTANCE, r.id))).toMatchObject({
      verdict: "refused",
      why: "min_gap",
    });
    // Answered once: the next check neither takes it nor expires it.
    expect(await evaluateGate(deps(bucket, "2026-09-12T12:15:00Z"))).toMatchObject({ run: false, reason: "not_due" });
    expect(bucket.getJson(stateKeys.runRequested(INSTANCE, r.id))).toMatchObject({
      verdict: "refused",
      why: "min_gap",
    });
    // A request signed once the gap has passed is taken.
    const later = request(alice, { created: "2026-09-12T12:21:00.000Z", not_after: "2026-09-12T12:51:00.000Z" });
    write(bucket, later);
    expect(await evaluateGate(deps(bucket, "2026-09-12T12:30:14Z"))).toMatchObject({ run: true, trigger: "manual" });
  });

  it("answers a request past the day's limit as not taken, and says so", async () => {
    const bucket = fakeBucket();
    scheduledRunAt(bucket, "2026-09-12T06:00:30Z");
    // Six acceptances already recorded today: this install's shipped ceiling.
    for (let i = 0; i < 6; i += 1) {
      const id = ulid(Date.parse("2026-09-12T07:00:00Z") + i * 60_000, new Uint8Array(10).fill(2));
      bucket.putJson(stateKeys.runRequested(INSTANCE, id), {
        v: 1,
        request_id: id,
        instance_id: INSTANCE,
        verdict: "accepted",
        decided: new Date(Date.parse("2026-09-12T07:00:00Z") + i * 60_000).toISOString(),
        run_id: ulid(Date.parse("2026-09-12T07:00:00Z") + i * 60_000, new Uint8Array(10).fill(4)),
      });
    }
    const r = request(alice);
    write(bucket, r);
    expect(await evaluateGate(deps(bucket))).toMatchObject({ run: false, reason: "manual_blocked" });
    expect(bucket.getJson(stateKeys.runRequested(INSTANCE, r.id))).toMatchObject({
      verdict: "refused",
      why: "daily_limit",
    });
  });

  // The keys under console/runs/ are the console's to choose, so a hostile one can write far-future ULIDs. The gate
  // bounds the listing on both sides and never reads a key dated outside the window at all.
  it("ignores a request key dated outside the window a live request could occupy", async () => {
    const bucket = fakeBucket();
    scheduledRunAt(bucket, "2026-09-12T06:00:30Z");
    const far = request(alice, { created: "2030-01-01T00:00:00.000Z", not_after: "2030-01-01T00:10:00.000Z" });
    write(bucket, far);
    expect((await evaluateGate(deps(bucket))).run).toBe(false);
    expect(bucket.objects.has(stateKeys.runRequested(INSTANCE, far.id))).toBe(false);
    // Not even read: nothing under console/runs/ was fetched.
    expect(bucket.trace.some((t) => t.startsWith(`s3:get ${stateKeys.consoleRun(INSTANCE, far.id)}`))).toBe(false);
  });

  it("never lets a request displace the schedule: a due run is scheduled, and answers the request", async () => {
    const bucket = fakeBucket();
    const r = request(alice);
    write(bucket, r);
    expect(await evaluateGate(deps(bucket))).toMatchObject({ run: true, trigger: "scheduled", request_id: r.id });
    expect(bucket.getJson(stateKeys.runRequested(INSTANCE, r.id))).toMatchObject({
      verdict: "accepted",
      served_by: "scheduled",
    });
    // A request that does not verify is refused on a scheduled check too, and the scheduled run still starts.
    const bad = fakeBucket();
    const m = request(mallory);
    write(bad, m);
    const verdict = await evaluateGate(deps(bad));
    expect(verdict).toMatchObject({ run: true, trigger: "scheduled" });
    expect(verdict).not.toHaveProperty("request_id");
    expect(bad.getJson(stateKeys.runRequested(INSTANCE, m.id))).toMatchObject({
      verdict: "refused",
      why: "not_operator",
    });
  });

  // Incomplete request listings must never settle or accept a request returned on an earlier page: manual ticks stop
  // as unreadable and scheduled ticks proceed without consuming the pending request.
  it.each([
    { label: "hits the two-page cap", missingContinuation: false },
    { label: "drops its continuation token", missingContinuation: true },
  ])("leaves a valid request pending when the request listing $label", async ({ missingContinuation }) => {
    const withTruncatedRequests = (withScheduledDone: boolean) => {
      const bucket = fakeBucket();
      if (withScheduledDone) scheduledRunAt(bucket, "2026-09-12T06:00:30Z");
      const r = request(alice);
      write(bucket, r);
      const requestKey = stateKeys.consoleRun(INSTANCE, r.id);
      const requestsPrefix = stateKeys.consoleRuns(INSTANCE);
      const baseSend = bucket.client.send.bind(bucket.client);
      let listCalls = 0;
      const client = {
        send: async (cmd: unknown) => {
          const input = (cmd as { input?: { Prefix?: string; ContinuationToken?: string } }).input;
          if (cmd?.constructor?.name === "ListObjectsV2Command" && input?.Prefix === requestsPrefix) {
            listCalls += 1;
            if (listCalls === 1) {
              return {
                Contents: [{ Key: requestKey }],
                IsTruncated: true,
                ...(missingContinuation ? {} : { NextContinuationToken: "page-2" }),
              };
            }
            return {
              Contents: [],
              IsTruncated: true,
              NextContinuationToken: "page-3",
            };
          }
          return await baseSend(cmd as never);
        },
      };
      const store = new StateStore({ s3: client as never, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
      return { bucket, r, store };
    };

    const manual = withTruncatedRequests(true);
    expect(await evaluateGate(deps(manual.bucket, NOW, { store: manual.store }))).toMatchObject({
      run: false,
      reason: "unreadable",
    });
    expect(manual.bucket.objects.has(stateKeys.runRequested(INSTANCE, manual.r.id))).toBe(false);

    const scheduled = withTruncatedRequests(false);
    const verdict = await evaluateGate(deps(scheduled.bucket, NOW, { store: scheduled.store }));
    expect(verdict).toMatchObject({ run: true, trigger: "scheduled" });
    expect(verdict).not.toHaveProperty("request_id");
    expect(scheduled.bucket.objects.has(stateKeys.runRequested(INSTANCE, scheduled.r.id))).toBe(false);
  });
});
