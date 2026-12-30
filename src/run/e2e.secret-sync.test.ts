import { describe, expect, it } from "vitest";
import type { TrailEvent } from "../collectors/aws/trail-event.js";
import { readSnapshot } from "../console/model/cases.js";
import { caseBody } from "../console/pages/case.js";
import { renderFinding } from "../console/pages/finding.js";
import { renderFindings } from "../console/pages/findings.js";
import { liveSections } from "../console/pages/now.js";
import { emberHash } from "../embers/registry.js";
import { EMBER_TYPE_LABELS } from "../model/config.js";
import { type Finding, type InstanceId, SnapshotManifest, stateKeys, tidFor } from "../model/index.js";
import { projectEvidence } from "../rules/evidence-view.js";
import { StateStore } from "../state/s3.js";
import { DAY_MS, type Estate, HOME_REGION, HUB, makeOfflineEstate, T0 } from "./__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "./__fixtures__/live-runs.js";
import { compositionOf } from "./composition.js";

// Prerecorded synthetic observations. The test runs no workload and makes no secret request. One fixture marker
// stands in for independently verified evidence from the already-existing ember detector.
const MIN = 60_000;
const ROLE = "sample-sync-role";
const ROLE_ARN = `arn:aws:iam::${HUB}:role/${ROLE}`;
const ROLE_ID = "AROAFIXTURESYNCPAST01";
const RECREATED = "AROAFIXTURESYNCPAST02";
const PROVIDER = `arn:aws:iam::${HUB}:oidc-provider/oidc.eks.${HOME_REGION}.amazonaws.com/id/0123456789ABCDE`;
const SUBJECT = "system:serviceaccount:sample-system:sample-sync";
const resource = (n: number, region: string = HOME_REGION) =>
  `arn:aws:secretsmanager:${region}:${HUB}:secret:sample-entry-${n}-ABCDEF`;
const timestamp = (t: number) => new Date(t).toISOString();
const serialId = (n: number) => `e47bf1e6-c1f9-4a56-8cc5-${n.toString(16).padStart(12, "0")}`;

function recordedMinute(
  at: number,
  serial: number,
  options: {
    role?: string;
    sessions?: number;
    offset?: number;
    readCount?: number;
    source?: string;
    global?: boolean;
    hint?: boolean;
    region?: string;
  } = {},
): TrailEvent[] {
  const roleId = options.role ?? ROLE_ID;
  const count = options.sessions ?? 1;
  const sessions = Array.from({ length: count }, (_, i) => {
    const name = `sample-session-${serial}-${i}`;
    return {
      identity: `${roleId}:${name}`,
      arn: `arn:aws:sts::${HUB}:assumed-role/${ROLE}/${name}`,
      key: `ASIAFIXTURE${String(serial + i).padStart(12, "0")}`,
    };
  });
  const base = {
    eventVersion: "1.09",
    awsRegion: options.region ?? HOME_REGION,
    recipientAccountId: HUB,
    readOnly: true,
    sourceIPAddress: options.source ?? "198.51.100.20",
    userAgent: "aws-sdk-go-v2/1.31 fixture",
  };
  const mints = sessions.map((s, i) => ({
    ...base,
    eventID: serialId(serial * 1000 + i),
    eventTime: timestamp(at - 3_000),
    eventName: "AssumeRoleWithWebIdentity",
    eventSource: "sts.amazonaws.com",
    awsRegion: options.global ? HOME_REGION : base.awsRegion,
    tlsDetails: {
      clientProvidedHostHeader: options.global ? "sts.amazonaws.com" : `sts.${base.awsRegion}.amazonaws.com`,
    },
    ...(options.global
      ? { additionalEventData: { RequestDetails: { endpointType: "global", awsServingRegion: HOME_REGION } } }
      : {}),
    userIdentity: { type: "WebIdentityUser", identityProvider: PROVIDER },
    requestParameters: { roleArn: ROLE_ARN },
    responseElements: {
      credentials: { accessKeyId: s.key, expiration: timestamp(at + 60 * MIN) },
      assumedRoleUser: { arn: s.arn, assumedRoleId: s.identity },
      provider: PROVIDER,
      audience: "sts.amazonaws.com",
      subjectFromWebIdentityToken: SUBJECT,
    },
  }));
  const reads = Array.from({ length: options.readCount ?? 12 }, (_, i) => {
    const s = sessions[i % sessions.length];
    if (s === undefined) throw new Error("fixture request has no session");
    const secretArn = resource((options.offset ?? 0) + i, base.awsRegion);
    return {
      ...base,
      eventID: serialId(serial * 1000 + 100 + i),
      eventTime: timestamp(at + (i < 45 ? i * 130 : 6500 + (i - 45) * 600)),
      eventName: "GetSecretValue",
      eventSource: "secretsmanager.amazonaws.com",
      userIdentity: {
        type: "AssumedRole",
        arn: s.arn,
        principalId: s.identity,
        accountId: HUB,
        accessKeyId: s.key,
        sessionContext: {
          sessionIssuer: { type: "Role", arn: ROLE_ARN, principalId: roleId, accountId: HUB },
          ...(options.hint === false ? {} : { webIdFederationData: { federatedProvider: PROVIDER } }),
        },
      },
      requestParameters: { secretId: secretArn },
      resources: [{ ARN: secretArn, type: "AWS::SecretsManager::Secret", accountId: HUB }],
      responseElements: null,
    };
  });
  return [...mints, ...reads];
}

const range = (n: number): number[] => Array.from({ length: n }, (_, i) => i);
const day = (at: number, serial: number): TrailEvent[] =>
  Array.from({ length: 4 }, (_, i) => recordedMinute(at + i * MIN, serial + 10 * i)).flat();
const t1 = T0 - 35 * MIN;
const t2 = t1 + DAY_MS;
const SYNC_REGION = "us-west-2";
const measured = (at: number, serial: number, global = false) =>
  Array.from({ length: 4 }, (_, i) =>
    recordedMinute(at + i * MIN, serial + i * 10, { readCount: 12, global, region: SYNC_REGION }),
  ).flat();
const t3 = t2 + DAY_MS;
const steady = [...measured(t1, 100), ...measured(t2, 200, true), ...measured(t3, 300, true)];
const offPattern = recordedMinute(t3 + 50 * MIN, 500, { sessions: 10, source: "198.51.100.21", region: SYNC_REGION });
const newRole = recordedMinute(t3 + DAY_MS, 600, { role: RECREATED, region: SYNC_REGION });
const observations = (run: Awaited<ReturnType<typeof liveRun>>, date: string) =>
  Object.keys(compositionOf(run.artifacts).roll?.aggregates.daily[date]?.role_secret_pairs ?? {}).filter((key) =>
    key.includes("|sync:"),
  );
const syncBursts = (findings: readonly Finding[]) =>
  findings.filter((f) => f.rule_id === "V-018" && f.facts.code === "SECRET_BURST");

function snapshot(estate: Estate) {
  const snap = readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
  if (!snap.ok) throw new Error(`fixture live snapshot rejected at ${snap.path}`);
  return snap.value;
}

function casesFor(estate: Estate) {
  return snapshot(estate).cases.filter((c) => c.actors.some((a) => a.value.estate.includes(ROLE)));
}

async function readBoard(estate: Estate, run: Awaited<ReturnType<typeof liveRun>>, profile: "full" | "log" = "full") {
  const store = new StateStore({
    s3: estate.bucket.client,
    bucket: "unused",
    instance_id: LIVE_INSTANCE as InstanceId,
  });
  const board = await store.withProfile(profile).getDashboardRunInput(run.run_id);
  if (board === null) throw new Error("fixture run did not persist a dashboard");
  return board;
}

describe("recorded EKS workload secret sync through the scan and console", () => {
  it("judges the first scan against recorded refreshes", async () => {
    const estate = makeOfflineEstate({ signed: true });
    estate.genesisAt = T0 - 100 * MIN;
    estate.scenario.syncRole = { name: ROLE, id: ROLE_ID, created: new Date(T0 - 40 * DAY_MS) };
    estate.scenario.regionalHistory = true;
    const window = (minutesAgo: number, serial: number, offset = 0) =>
      Array.from({ length: 3 }, (_, i) =>
        recordedMinute(T0 - (minutesAgo - i) * MIN, serial + i, {
          offset,
          readCount: offset === 0 ? 26 : 27,
          region: SYNC_REGION,
          global: true,
        }),
      ).flat();
    estate.scenario.history = [...window(190, 100), ...window(150, 200), ...window(85, 300), ...window(30, 400, 100)];
    const result = await liveRun(estate, 1);
    const bursts = syncBursts(result.artifacts.findings);
    expect(bursts.every((f) => f.facts.outside_org === false)).toBe(true);
    expect(bursts.filter((f) => f.severity.assigned !== "info")).toHaveLength(1);
    expect(bursts.find((f) => f.severity.assigned !== "info")?.facts).toMatchObject({
      distinct: 27,
      first_burst_at: timestamp(T0 - 30 * MIN).replace(".000Z", "Z"),
    });
    const live = snapshot(estate);
    const b = live.cases.find((c) => c.findings.some((id) => bursts.some((f) => f.finding_id === id)));
    const codes = b?.findings
      .map((id) => result.artifacts.findings.find((f) => f.finding_id === id))
      .map((f) => [f?.rule_id, f?.facts.code ?? f?.facts.check]);
    expect(b?.exposed_count, JSON.stringify(codes)).toBe(27);
    expect(b?.blast_radius.observed_count).toBe(27);
    expect(b?.severity.word).not.toBe("critical");
    expect(b?.severity.confidence).toEqual(b?.confidence);
    expect(b?.confidence.basis.evidence_records).toBeGreaterThanOrEqual(25);
    // Under load this took 20 s. It runs a full first scan and checks the persisted findings and console.
  }, 65_000);

  it("uses two committed full scans before quieting a separate log window, and keeps role and case identities stable", async () => {
    const estate = makeOfflineEstate();
    estate.scenario.syncRole = { name: ROLE, id: ROLE_ID, created: new Date(t1 - DAY_MS) };
    estate.scenario.regionalHistory = true;
    estate.scenario.history = [...steady, ...offPattern, ...newRole];
    estate.scenario.historyPageSize = 50;
    for (let i = 1; i <= 2; i++) {
      if (i === 2) estate.clock.advance(DAY_MS);
      const run = await liveRun(estate, i, { again: i > 1 });
      // Day zero files the first burst. The next day the role re-reads the secrets it read the day before: routine by
      // its known secrets and its schedule, as alpha.2 kept it, before any sync proof exists.
      const contexts = syncBursts(run.artifacts.findings).map((f) => f.facts.sync_context);
      if (i === 1) expect(contexts).toContain("unknown");
      else expect(contexts).toEqual([]);
      const day = timestamp(i === 1 ? t1 : t2).slice(0, 10);
      const scopes = compositionOf(run.artifacts).eventScopes.find(
        (w) => w.account === HUB && w.region === (i === 1 ? SYNC_REGION : HOME_REGION),
      );
      expect(scopes?.normalized_names).toContain("AssumeRoleWithWebIdentity");
      expect(observations(run, day)).toHaveLength(1);
      const manifest = SnapshotManifest.parse(
        estate.bucket.getJson(
          stateKeys.manifest({ instance_id: LIVE_INSTANCE as InstanceId, profile: "full" }, run.run_id),
        ),
      );
      expect(manifest.trusted_state?.aggregates).toBeDefined();
    }
    estate.clock.advance(DAY_MS);
    const third = await liveRun(estate, 3, { again: true, profile: "log" });
    const early = syncBursts(third.artifacts.findings);
    expect(compositionOf(third.artifacts).syncAggregatesBound).toBe(true);
    expect(
      third.artifacts.events.filter((e) => Date.parse(e.time) >= t3 && e.event_name === "GetSecretValue"),
    ).toHaveLength(48);
    expect(early.every((f) => Date.parse(String(f.facts.last_call_at)) < t3)).toBe(true);
    const cleanBoard = await readBoard(estate, third, "log");
    const now = liveSections({
      page: "now",
      snapshot: snapshot(estate),
      board: cleanBoard,
      boardNotice: "",
      now: new Date(estate.clock.now()),
    });
    expect(now).not.toContain("A stolen session is breaking in.");
    expect(now).not.toContain("Attack in progress");

    // Keep the same covered reads but damage a row in the actual global STS delivery Region.
    const mint = steady.find((e) => e.eventName === "AssumeRoleWithWebIdentity" && Date.parse(e.eventTime) >= t3);
    if (mint === undefined) throw new Error("expected a global issuance fixture");
    estate.scenario.history = [...steady, ...offPattern, ...newRole, { ...mint, eventID: "invalid-uuid" }];
    estate.clock.advance(5 * MIN);
    const incomplete = await liveRun(estate, 4, { again: true, profile: "log" });
    const east = compositionOf(incomplete.artifacts).eventScopes.find(
      (w) => w.account === HUB && w.region === HOME_REGION,
    );
    expect(
      east?.families
        ?.find((f) => f.family === "session_mint")
        ?.names.find((n) => n.name === "AssumeRoleWithWebIdentity"),
    ).toMatchObject({ exhausted: true });
    expect(east?.normalized_names).not.toContain("AssumeRoleWithWebIdentity");
    // Without the sync proof the role's known secrets still keep its routine reads quiet.
    expect(
      syncBursts(incomplete.artifacts.findings).some(
        (f) => f.facts.sync_context === "unknown" && Date.parse(String(f.facts.last_call_at)) >= t3,
      ),
    ).toBe(false);

    estate.scenario.history = [...steady, ...offPattern, ...newRole];
    estate.clock.advance(35 * MIN);
    const next = await liveRun(estate, 5, { again: true, profile: "log" });
    const hit = syncBursts(next.artifacts.findings).find((f) => f.facts.sync_context === "differs");
    if (hit === undefined) throw new Error("expected a same-role finding");
    expect(hit.facts).toMatchObject({ calls: 12, distinct: 12, sessions: 10, sessions_shown: 8 });
    expect(hit.evidence.map((x) => x.ref).sort()).toEqual(
      offPattern
        .filter((e) => e.eventName === "GetSecretValue")
        .map((e) => tidFor(e.eventID))
        .sort(),
    );
    const board = await readBoard(estate, next, "log");
    const row = board.findings.find((f) => f.fid === hit.finding_id);
    if (row === undefined) throw new Error("expected the grouped board row");
    expect(row.resources[0]?.name).toBe(ROLE_ARN);
    const labels = row.resources.slice(1);
    expect(labels).toHaveLength(8);
    expect(new Set(labels.map((r) => r.name)).size).toBe(8);
    expect(labels.every((r) => /^Session [0-9a-f]{16}$/.test(r.name ?? ""))).toBe(true);
    const detail = renderFinding({
      board,
      finding: row,
      evidence: projectEvidence(hit, { records: [], events: next.artifacts.events }),
      role: "viewer",
      intent: null,
      runs: [],
      now: new Date(board.generated_at),
    });
    expect(detail.body).toContain("10 sessions under one role. 8 shown in detail.");
    expect(detail.body).not.toContain("sample-session-500-");
    for (const [i, label] of labels.entries()) {
      const ref = row.evidence[i];
      expect(ref).toBeDefined();
      // The ticket on the page names the sessions too. The evidence card is where each has its record.
      const from = detail.body.indexOf(label.name ?? "", detail.body.indexOf('id="evidence"'));
      expect(from).toBeGreaterThanOrEqual(0);
      const citation = `evidence-${ref}`;
      expect(detail.body.slice(from).split("</li>")[0]).toContain(
        `href="#${encodeURIComponent(citation)}"><code>${ref}</code>`,
      );
      expect(detail.body).toContain(`id="${citation}"`);
    }
    expect(renderFindings(board, new URLSearchParams("view=all&rule=V-018")).body).toContain(ROLE);
    const ids = casesFor(estate).map((c) => c.case_id);
    expect(ids.length).toBeGreaterThan(0);

    // Replay the control window with its mint and federation hints missing.
    estate.scenario.history = [
      ...steady,
      ...offPattern
        .filter((e) => e.eventName === "GetSecretValue")
        .map((e) => ({
          ...e,
          userIdentity: {
            ...e.userIdentity,
            sessionContext: { sessionIssuer: e.userIdentity?.sessionContext?.sessionIssuer },
          },
        })),
      ...newRole,
    ] as TrailEvent[];
    estate.clock.advance(5 * MIN);
    const opaque = await liveRun(estate, 6, { again: true, profile: "log" });
    // Without the hints the reads are the role's known secrets: nothing new is filed, and the row stays as it was shown.
    expect(syncBursts(opaque.artifacts.findings).find((f) => f.finding_id === hit.finding_id)?.facts.sync_context).toBe(
      "differs",
    );
    expect(casesFor(estate).map((c) => c.case_id)).toEqual(ids);
    estate.scenario.history = [...steady, ...offPattern, ...newRole];
    estate.clock.advance(5 * MIN);
    const back = await liveRun(estate, 7, { again: true, profile: "log" });
    expect(syncBursts(back.artifacts.findings).find((f) => f.finding_id === hit.finding_id)?.facts.sync_context).toBe(
      "differs",
    );
    expect(casesFor(estate).map((c) => c.case_id)).toEqual(ids);

    estate.scenario.syncRole = { name: ROLE, id: RECREATED, created: new Date(t3 + 12 * 60 * MIN) };
    estate.clock.advance(23 * 60 * MIN + 10 * MIN);
    const recreated = await liveRun(estate, 8, { again: true });
    expect(syncBursts(recreated.artifacts.findings)).toContainEqual(
      expect.objectContaining({
        finding_id: expect.not.stringMatching(hit.finding_id),
        facts: expect.objectContaining({ principal_h: hit.facts.principal_h, sync_context: "unknown" }),
      }),
    );
  }, 120_000);

  it("learns a sync whose reads name the secret only in the request, and still judges the same role reading others", async () => {
    // The trail writes a secret read with the secret in the request and no list of resources.
    const asked = (events: readonly TrailEvent[]): TrailEvent[] =>
      events.map((e) => {
        const { resources: _listed, ...rest } = e as TrailEvent & { resources?: unknown };
        return rest as TrailEvent;
      });
    const others = recordedMinute(t3 + 10 * MIN, 500, { offset: 100, region: SYNC_REGION });
    const estate = makeOfflineEstate();
    estate.scenario.syncRole = { name: ROLE, id: ROLE_ID, created: new Date(t1 - DAY_MS) };
    estate.scenario.regionalHistory = true;
    estate.scenario.history = asked([...steady, ...others]);
    estate.scenario.historyPageSize = 50;
    for (let i = 1; i <= 2; i++) {
      if (i === 2) estate.clock.advance(DAY_MS);
      const run = await liveRun(estate, i, { again: i > 1 });
      expect(observations(run, timestamp(i === 1 ? t1 : t2).slice(0, 10))).toHaveLength(1);
    }
    estate.clock.advance(DAY_MS);
    const third = await liveRun(estate, 3, { again: true, profile: "log" });
    const today = third.artifacts.findings.filter(
      (f) =>
        f.rule_id === "V-018" &&
        ["SECRET_BURST", "SECRET_SWEEP_NEW"].includes(String(f.facts.code)) &&
        Date.parse(String(f.facts.last_call_at)) >= t3,
    );
    const theirs = new Set<string>(others.map((e) => tidFor(e.eventID)));
    expect(today.map((f) => [f.facts.code, f.facts.sync_context])).toContainEqual(["SECRET_BURST", "differs"]);
    for (const f of today) expect(f.evidence.every((c) => theirs.has(c.ref))).toBe(true);
  }, 120_000);

  it("learns a sync first seen after the watch began, though both of its checks file it until then", async () => {
    // Every read of a day is after the watch began, so no earlier refresh vouches for the first of them.
    const at = (n: number) => T0 - 90 * MIN + n * DAY_MS;
    const estate = makeOfflineEstate();
    estate.genesisAt = T0 - 10 * DAY_MS;
    estate.scenario.syncRole = { name: ROLE, id: ROLE_ID, created: new Date(T0 - 40 * DAY_MS) };
    estate.scenario.regionalHistory = true;
    estate.scenario.history = range(4)
      .flatMap((n) => measured(at(n), 100 * (n + 1)))
      .map((e) => {
        const { resources: _listed, ...rest } = e as TrailEvent & { resources?: unknown };
        return rest as TrailEvent;
      });
    estate.scenario.historyPageSize = 50;
    const filed: string[][] = [];
    for (const n of range(4)) {
      if (n > 0) estate.clock.advance(DAY_MS);
      const run = await liveRun(estate, n + 1, { again: n > 0 });
      expect(observations(run, timestamp(at(n)).slice(0, 10)), `day ${n + 1}`).toHaveLength(1);
      filed.push(
        run.artifacts.findings
          .filter((f) => f.rule_id === "V-018" && Date.parse(String(f.facts.last_call_at)) >= at(n))
          .map((f) => `${f.facts.code} ${f.facts.sync_context}`)
          .sort(),
      );
    }
    const both = ["SECRET_BURST unknown", "SECRET_SWEEP_NEW unknown"];
    expect(filed).toEqual([both, both, [], []]);
  }, 120_000);

  it("keeps routine sync unknown when the session-issuance read is partial", async () => {
    const estate = makeOfflineEstate();
    estate.scenario.history = day(t1, 100);
    estate.scenario.historyPageSize = 3;
    estate.scenario.historyDenied = { name: "AssumeRoleWithWebIdentity", afterPages: 1 };
    const partial = await liveRun(estate, 1);
    const family = compositionOf(partial.artifacts)
      .eventScopes.find((e) => e.account === HUB && e.region === HOME_REGION)
      ?.families?.find((f) => f.family === "session_mint");
    expect(family?.names.find((n) => n.name === "AssumeRoleWithWebIdentity")).toMatchObject({
      exhausted: false,
      stop: "AccessDenied",
    });
    const hits = syncBursts(partial.artifacts.findings);
    expect(hits).toEqual([expect.objectContaining({ facts: expect.objectContaining({ sync_context: "unknown" }) })]);
    const board = await readBoard(estate, partial);
    const row = board.findings.find((r) => r.fid === hits[0]?.finding_id);
    if (row === undefined) throw new Error("expected the uncertain row");
    expect(row.observed).toContain("Routine sync context could not be established");
    expect(casesFor(estate).every((c) => c.status !== "active_attack")).toBe(true);
  }, 120_000);

  it("does not vouch for an exhausted name when a row cannot be normalized", async () => {
    const estate = makeOfflineEstate();
    estate.scenario.syncRole = { name: ROLE, id: ROLE_ID, created: new Date(t1 - DAY_MS) };
    const records = day(t1, 100);
    const bad = records.find((e) => e.eventName === "GetSecretValue");
    if (bad === undefined) throw new Error("expected fixture row");
    estate.scenario.history = [...records, { ...bad, eventID: "malformed-uuid" }];
    const run = await liveRun(estate, 1);
    const scope = compositionOf(run.artifacts).eventScopes.find((w) => w.account === HUB && w.region === HOME_REGION);
    expect(
      scope?.families?.find((f) => f.family === "ember_probe")?.names.find((n) => n.name === "GetSecretValue"),
    ).toMatchObject({ exhausted: true });
    expect(scope?.normalized_names).toBeDefined();
    expect(scope?.normalized_names).not.toContain("GetSecretValue");
    expect(observations(run, timestamp(t1).slice(0, 10))).toEqual([]);
    expect(syncBursts(run.artifacts.findings).map((f) => f.facts.sync_context)).toContain("unknown");
  }, 120_000);

  it("independently raises a fixture marker under the same role without a warm baseline", async () => {
    const estate = makeOfflineEstate();
    estate.scenario.history = [...day(t1, 100), ...recordedMinute(T0 + 25 * MIN, 700, { sessions: 2, offset: 50 })];
    estate.scenario.historyPageSize = 50;
    const id = resource(50);
    const salt = "5e".repeat(32);
    await liveRun(estate, 1);
    estate.clock.advance(60 * MIN);
    const run = await liveRun(estate, 2, {
      again: true,
      embers: {
        fixture: JSON.stringify({ v: 1, embers: [{ kind: "secret", id }] }),
        registry: {
          salt,
          count: 1,
          embers: [{ kind: "secret", h: emberHash(salt, "secret", id), type_label: EMBER_TYPE_LABELS.secret }],
        },
      },
    });
    expect(syncBursts(run.artifacts.findings)).toHaveLength(1);
    expect(run.artifacts.findings).toContainEqual(
      expect.objectContaining({
        rule_id: "V-045",
        facts: expect.objectContaining({ check: "EMBER_SECRET_READ" }),
      }),
    );
    const active = casesFor(estate).find((c) => c.status === "active_attack");
    if (active === undefined) throw new Error("expected the independent fixture evidence to escalate");
    expect(caseBody(snapshot(estate), active)).toContain("Attack in progress");
  }, 120_000);
});
