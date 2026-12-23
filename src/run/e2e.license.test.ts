import { createHash, createPrivateKey, sign } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { FIXTURE_PARAMS_SHA, fixtureObjects } from "../authority/__fixtures__/trust-release.js";
import { evidenceOf } from "../authority/evidence.js";
import type { Now } from "../authority/kernel/clock.js";
import { setupCommitment } from "../authority/kernel/genesis.js";
import type { JsonObject } from "../authority/kernel/kinds/read.js";
import { parseLicenseKeys } from "../authority/kernel/license.js";
import { type LicenseStatus, licenseStatus } from "../authority/kernel/licstate.js";
import { valueSha256 } from "../authority/kernel/policykeys.js";
import type { HubVersion } from "../authority/kernel/walk.js";
import { GENESIS_TAG, type HubSource, type TagSource } from "../authority/read.js";
import { FoldClock } from "../authority/time.js";
import { DERIVED_PREFIX } from "../authority/trust-facts.js";
import type { HubSession } from "../aws/identity.js";
import { renderVerify } from "../cli/authority.js";
import { consoleHarness } from "../console/__fixtures__/signing.js";
import { ledgerBody } from "../console/pages/ledger.js";
import { gateOutbound } from "../llm/gate.js";
import { createObsLogger } from "../log.js";
import { BOARD_URL, notification } from "../notify/__fixtures__/notification.js";
import { gateWebhook, withheldText } from "../notify/deliver.js";
import { emailBody } from "../notify/email.js";
import { neverPostNotification } from "../notify/gate.js";
import { notificationLink, runNotification } from "../notify/push.js";
import { slackWebhookFingerprint } from "../notify/slack-webhook.js";
import { openEstate, v020Input } from "../rules/__fixtures__/V-020.js";
import { RuleCtxInput } from "../rules/ctx.js";
import { runDetection } from "../rules/index.js";
import { selfCodeSpec } from "../rules/selfcodes.js";
import type { StateStore } from "../state/index.js";
import { ACCOUNT, INSTANCE, keeperId, Ledger, newKey, SETUP_CODE } from "../testing/authority-ledger.js";
import { defendTestLicense } from "../testing/license-keys.js";
import { deliverWebhook, stagedCourierSigner } from "../witness/courier/webhook.js";
import { type AuthoritySources, authorityPhase, licenseSignals, runLicenseLines } from "./authority.js";
import type { StepContext } from "./lifecycle.js";
import {
  jsonChannelIds,
  jsonWebhookTargets,
  mailRun,
  noticeTopicArn,
  runWebhookBody,
  triggerFindings,
} from "./push.js";
import {
  pageWatchWarning,
  watchChannels,
  watchLedger,
  watchScopeWords,
  watchSigner,
  watchWithState,
} from "./watch-scope.js";

// end to end: the license a run's authority fold holds, surfaced everywhere the design says and nowhere else ("Where
// the state is shown"; section 10). The findings are LICENSE_INVALID (high), LICENSE_EXPIRING (low at 30, 14, 7 and 1
// days) and LICENSE_KEYS_HORIZON (low); expired and unlicensed are report lines and banners, never findings. Nothing
// here changes what the run watches: no state raises a critical.

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

const DAY = 86_400_000;
const hubSession = { kind: "hub", account: ACCOUNT } as unknown as HubSession;

// A license signed by a key this release does not ship: the fold must judge it `invalid (unknown_key)`.
const PRIV = createPrivateKey({
  key: Buffer.concat([
    Buffer.from("302e020100300506032b657004220420", "hex"),
    createHash("sha256").update("wardensec wdl1 test vector key 1", "utf8").digest(),
  ]),
  format: "der",
  type: "pkcs8",
});
const TEST_KEYS = parseLicenseKeys([
  {
    kid: "wd-test-0000000000000001",
    alg: "Ed25519",
    public_key: "lZ6QB4BG_WKY14MnVLJ6qpSVPOA3aisStyx6DxEtU74",
    not_after: "2028-10-02T00:00:00Z",
  },
]);
const iso = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
function mint(o: { plan: string; features: string[]; issued: number; expires: number; hub?: string }): string {
  const payload = {
    v: 1,
    kid: "wd-test-0000000000000001",
    license_id: "00000000-0000-4000-8000-000000000001",
    account_id: "a3e9c2d4-7b16-4f08-8c5a-2e9d1b6f4a73",
    licensee: "Example Ltd",
    estate: "production",
    hub_account_id: o.hub ?? null,
    plan: o.plan,
    features: o.features,
    issued_at: iso(o.issued),
    not_before: iso(o.issued),
    expires_at: iso(o.expires),
  };
  const body = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  return `WDL1.${body}.${sign(null, Buffer.from(`WDL1.${body}`), PRIV).toString("base64url")}`;
}

function sourcesOf(L: Ledger): (s: AbortSignal) => AuthoritySources {
  return () => {
    const hub: HubSource = {
      listVersions: async () => {
        await Promise.resolve();
        return {
          objects: L.hub.map((x: HubVersion) => ({
            key: x.key,
            version_id: x.version_id,
            lm: x.lm,
            size: x.size,
            etag: x.etag,
            storage_class: x.storage_class,
            delete_marker: x.delete_marker,
          })),
          next: null,
        };
      },
      getObject: async (key, version_id) => {
        await Promise.resolve();
        const v = L.hub.find((x) => x.key === key && x.version_id === version_id);
        if (v?.bytes == null) throw new Error("x");
        return { bytes: v.bytes };
      },
    };
    const tags: TagSource = { roleTags: async () => ({ [GENESIS_TAG]: setupCommitment(SETUP_CODE) as string }) };
    return { hub, mailbox: null, tags, checkpoint: null };
  };
}

function store() {
  const objects = new Map<string, Uint8Array>();
  return {
    scope: { instance_id: INSTANCE, profile: "full" },
    getBytes: (key: string) => Promise.resolve(objects.get(key) ?? null),
    putBytes: (key: string, bytes: Uint8Array) => {
      objects.set(key, bytes);
      return Promise.resolve();
    },
  } as unknown as StateStore;
}

const ctx = {
  run: { config: { config: { instance_id: INSTANCE, authority: { generation: 1 } } } },
  log: { info: () => undefined },
} as unknown as StepContext;

function fold(license: string | null) {
  const L = new Ledger();
  L.genesis([newKey(keeperId(1))], undefined, { license });
  return authorityPhase({
    ctx,
    hub: hubSession,
    store: store(),
    sources: sourcesOf(L),
    seen: null,
    clock: new FoldClock({ wall: () => L.t, mono: () => 0 }),
  });
}

const GATE = { packs: ["core"] as const, canaries: [], allowed_links: [BOARD_URL] };
function reported(lines: readonly string[]) {
  const n = runNotification({ ...notification(), links: notificationLink("run bundle", BOARD_URL), lines });
  expect(neverPostNotification(n, GATE)).toEqual([]);
  expect(gateOutbound(JSON.stringify(n), { canaries: [], packs: ["core"] }).ok).toBe(true);
  return emailBody(n);
}

describe("the run surfaces the license it folded", () => {
  it("unlicensed: a report line, no finding, and the watch goes on", async () => {
    const run = await fold(null);
    expect(run.held.license.state).toBe("unlicensed");
    expect(run.signals.filter((s) => s.code.startsWith("LICENSE_"))).toEqual([]);
    expect(run.alarm).toBe(false);
    const lines = runLicenseLines(run);
    expect(lines).toEqual(["No license installed: watching only; changes need a license."]);
    expect(reported(lines)).toContain("No license installed: watching only");
  });

  it("invalid: LICENSE_INVALID (high), its line names the failure, and the licensee never leaves", async () => {
    // The fold refuses an unverifiable license at genesis and at license.install, so a held license turns invalid
    // when what it is judged against changes: here the account it names is not this install's.
    const run = await fold(null);
    const status = licenseStatus(
      [
        {
          text: mint({
            plan: "watch",
            features: ["watch"],
            hub: "111111111111",
            issued: run.now.early - DAY,
            expires: run.now.early + 300 * DAY,
          }),
          position: 0,
        },
      ],
      TEST_KEYS,
      { genesis_hub_account_id: ACCOUNT, sts_account_id: ACCOUNT },
      run.now,
    ).status;
    expect(status).toMatchObject({ state: "invalid", reason: "wrong_hub_account" });
    const held = { ...run, held: { ...run.held, license: status } };
    const raised = licenseSignals(status, run.now, ACCOUNT, null);
    expect(raised).toEqual([
      { code: "LICENSE_INVALID", account: ACCOUNT, subject: "license", facts: { reason: "wrong_hub_account" } },
    ]);
    expect(selfCodeSpec("LICENSE_INVALID").band).toEqual(["high", "high"]);
    const body = reported(runLicenseLines(held));
    expect(body).toContain("License not valid (wrong_hub_account): watching only; changes need a license.");
    expect(JSON.stringify(raised)).not.toContain("Example Ltd");
    expect(body).not.toContain("Example Ltd");
    expect(body).not.toContain("production");
  });

  it("a fold that could not read the ledger and holds no last known good says nothing about the license", async () => {
    const L = new Ledger();
    L.genesis([newKey(keeperId(1))]);
    const run = await authorityPhase({
      ctx,
      hub: hubSession,
      store: store(),
      sources: () => ({
        hub: {
          listVersions: () => Promise.reject(new Error("AccessDenied")),
          getObject: () => Promise.reject(new Error("x")),
        },
        mailbox: null,
        tags: { roleTags: async () => ({}) },
        checkpoint: null,
      }),
      seen: null,
      clock: new FoldClock({ wall: () => L.t, mono: () => 0 }),
    });
    expect(run.state.degraded).not.toBeNull();
    // Proof or silence: "no license installed" would be a claim the run could not make.
    expect(runLicenseLines(run)).toEqual([]);
    expect(run.signals.filter((s) => s.code.startsWith("LICENSE_"))).toEqual([]);
  });
});

describe("Watch paging with incomplete authority evidence", () => {
  it.each([
    "checkpoint",
    "release text",
    "parameters",
    "rule pack",
    "release stock",
    "guard manifest",
    "derived release",
    "run history",
    "record listing",
    "cold start",
    "off chain",
    "unreadable later",
  ] as const)("keeps its established paging scope with unread %s", async (kind) => {
    const pack = Buffer.from('{"v":1,"ctx":"wardensec.rulepack.v1","serial":1,"rules":[]}');
    const release = fixtureObjects({ pack });
    const releaseSha = release.running.release_sha256;
    const key = {
      "release text": `sha256/${releaseSha}`,
      parameters: `sha256/${FIXTURE_PARAMS_SHA}`,
      "rule pack": `sha256/${createHash("sha256").update(pack).digest("hex")}`,
      "release stock": `stock/${releaseSha}.txt`,
      "guard manifest": `sha256/${release.release.json_sha256}`,
      "derived release": `${DERIVED_PREFIX}${releaseSha}.json`,
    };
    const L = new Ledger(
      ACCOUNT,
      kind === "cold start"
        ? "cold0001"
        : kind === "off chain"
          ? "cold0002"
          : kind === "unreadable later"
            ? "cold0003"
            : INSTANCE,
    );
    const keeper = newKey(keeperId(1));
    const hook = "https://hooks.example.com/wardensec/in";
    const channels: JsonObject[] = [
      { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: "1".repeat(64) },
      {
        channel_id: "C-0000000b",
        role: "notice",
        kind: "email",
        fp: "2".repeat(64),
        keeper_id: keeper.keeper,
        confirm: true,
      },
    ];
    L.genesis([keeper], undefined, {
      license: defendTestLicense(L.account, L.t - DAY),
      channels: [
        ...channels,
        {
          channel_id: "C-0000000c",
          role: "alarm",
          kind: "webhook",
          fp: slackWebhookFingerprint(hook),
          format: "json",
          events: ["alarm"],
        },
      ],
    });
    const signingValue = `${"s".repeat(20)}Q7mZ-4kd_9TbRw2x`;
    const signingFingerprint = createHash("sha256").update(signingValue).digest("hex");
    L.put(
      "secret.stage",
      keeper.keeper,
      {
        secret: "webhook_signing_key",
        value_id: "v_courier",
        fingerprint: signingFingerprint,
      },
      { key: keeper },
    );
    L.put(
      "policy.change",
      keeper.keeper,
      {
        change: { key: "rules.packs", op: "add", value: "cognito" },
        effect: { class: "loud", before_sha256: valueSha256(["core"]), after_sha256: valueSha256(["core", "cognito"]) },
        reason: "Enable this detector.",
      },
      { key: keeper },
    );
    L.wait(3 * DAY);
    const runCtx = {
      ...ctx,
      run: { ...ctx.run, config: { config: { instance_id: L.instance, authority: { generation: 1 } } } },
    } as StepContext;
    const reads = sourcesOf(L);
    let attempts = 0;
    const sources = (signal: AbortSignal): AuthoritySources => {
      const input = reads(signal);
      if (kind === "checkpoint" || kind === "cold start" || kind === "off chain" || kind === "unreadable later")
        return {
          ...input,
          ...(kind === "unreadable later"
            ? {
                hub: {
                  ...input.hub,
                  getObject: (key, version, limit) =>
                    key === L.hub.at(-1)?.key
                      ? Promise.reject(new Error("unreadable row"))
                      : input.hub.getObject(key, version, limit),
                },
              }
            : {}),
          checkpoint: {
            newest: () => {
              attempts++;
              return Promise.reject(new Error("missing"));
            },
          },
        };
      if (kind === "run history")
        return {
          ...input,
          runs: {
            streams: () => {
              attempts++;
              return Promise.reject(new Error("denied"));
            },
            first: () => Promise.resolve(null),
          },
        };
      if (kind !== "record listing") return input;
      return {
        ...input,
        hub: {
          ...input.hub,
          async listVersions(token) {
            const page = await input.hub.listVersions(token);
            const row = page.objects[0];
            return row ? { ...page, objects: [...page.objects, { ...row, key: "r/malformed", lm: -1 }] } : page;
          },
        },
      };
    };
    const objects = {
      get: (name: string) => {
        if (Object.hasOwn(key, kind) && key[kind as keyof typeof key] === name) {
          attempts++;
          return Promise.resolve(null);
        }
        return release.store.get(name);
      },
      list: (prefix: string) => release.store.list(prefix),
    };
    const run = (broken: boolean) =>
      authorityPhase({
        ctx: runCtx,
        hub: hubSession,
        store: store(),
        sources: broken ? sources : reads,
        seen: null,
        release: release.running,
        releaseObjects: () => (broken ? objects : release.store),
        clock: new FoldClock({ wall: () => L.t, mono: () => 0 }),
      });
    const coldStart = kind === "cold start";
    const cold = coldStart || kind === "off chain";
    if (!coldStart) {
      const healthy = await run(false);
      expect(evidenceOf(healthy.state)).toEqual([]);
      expect(healthy.state.head?.hash).toBe(L.head?.hash);
      expect(watchLedger(healthy).policy.rules.packs).toContain("cognito");
      expect(jsonChannelIds(watchChannels(healthy))).toEqual(["C-0000000c"]);
      if (kind === "off chain") L.hub.pop();
      else {
        L.put(
          "policy.change",
          keeper.keeper,
          {
            change: { key: "rules.packs", op: "remove", value: "cognito" },
            effect: {
              class: "quiet",
              before_sha256: valueSha256(["core", "cognito"]),
              after_sha256: valueSha256(["core"]),
            },
            reason: "Change the coverage.",
          },
          { key: keeper },
        );
        L.put("witness.channels", keeper.keeper, { channels }, { key: keeper });
      }
    }
    const f = await run(true);
    expect(f.state.degraded).toBe("unread");
    expect(evidenceOf(f.state)).toContainEqual({
      kind: cold || kind === "unreadable later" ? "checkpoint" : kind,
      key: Object.hasOwn(key, kind)
        ? key[kind as keyof typeof key]
        : kind === "record listing"
          ? "r/malformed"
          : f.bucket,
    });
    if (kind !== "record listing") expect(attempts).toBe(2);
    const ledger = watchLedger(f);
    expect(ledger.policy.rules.packs).toEqual(cold ? ["core"] : ["core", "cognito"]);
    const unknown = kind === "unreadable later";
    const laterWords = unknown
      ? "Rows after the saved head could not be read, so the number of later scope changes is unknown."
      : "2 later scope changes are not applied.";
    expect(f.watch?.later).toBe(cold ? 0 : unknown ? "unknown" : 2);
    if (!cold) {
      const saved = f.watch?.projection;
      if (!saved || !f.input) throw new Error("missing saved coverage");
      const state = watchWithState(f.state, f.watch);
      const message = laterWords;
      expect(ledgerBody(state, f.now.early)).toContain(message);
      expect(ledgerBody(state, f.now.early)).toContain(saved.head.hash);
      expect(
        renderVerify({
          input: f.input,
          state,
          now: f.now,
          from: "aws",
          report: f.report,
          aws_answers: f.aws_answers,
          skewed: f.skewed,
        }).join("\n"),
      ).toContain(message);
    }

    expect(jsonChannelIds(watchChannels(f))).toEqual(cold ? [] : ["C-0000000c"]);
    const targets = jsonWebhookTargets(watchChannels(f), [hook]);
    expect(targets.map((target) => target.target_id)).toEqual(cold ? [] : ["C-0000000c"]);
    const estate = v020Input(openEstate());
    const detected = runDetection({
      ctx: RuleCtxInput.parse({ ...estate, run: { ...estate.run, packs: ledger.policy.rules.packs } }),
    });
    const findings = detected.findings.filter((finding) => finding.rule_id === "V-020");
    if (cold) expect(findings).toEqual([]);
    else expect(findings.some((finding) => finding.severity.assigned === "high")).toBe(true);
    const counts = {
      new: findings.length,
      changed: 0,
      resolved: 0,
      reopened: 0,
      persisting: 0,
      unobserved: 0,
      suppressed: 0,
      learning: 0,
      shadow: 0,
      open_critical: 0,
      open_high: findings.filter((item) => item.severity.assigned === "high").length,
      by_severity: {
        info: 0,
        low: 0,
        medium: 0,
        high: findings.filter((item) => item.severity.assigned === "high").length,
        critical: 0,
      },
    };
    if (!cold) {
      const target = targets[0];
      const signer = watchSigner(f) === signingFingerprint ? stagedCourierSigner(signingValue) : null;
      if (!target || !signer) throw new Error("missing saved JSON recipient or signing key");
      const runId = "01J8Z5QK7N9M2P4R6T8V0X1Y3Z";
      const id = "D-ABCDEFGHJKMNPQRSTVWX";
      const payload = runWebhookBody(
        {
          run_id: runId,
          profile: "full",
          state: "COMPLETE",
          finished: iso(L.t),
          counts,
          chain_hash: "a".repeat(64),
          license: "valid",
          open_alarms: 1,
          spki: signer.spki,
        },
        target.target_id,
        id,
      );
      const posts: string[] = [];
      const delivered = await deliverWebhook(
        { target, body: payload, delivery_id: id },
        {
          signer,
          release: "1.0.0",
          now: () => L.t,
          sleep: () => Promise.resolve(),
          resolve: () => Promise.resolve([{ address: "34.0.0.10", family: 4 }]),
          transport: (request) => {
            posts.push(request.body);
            return Promise.resolve({ status: 200 });
          },
          gate: (body) => gateWebhook(body, { packs: ["core"], canaries: [], allowed_links: [] }),
          withheld: (codes) => withheldText(runId, codes),
        },
      );
      expect(delivered).toMatchObject({ status: "delivered", withheld: false });
      expect(JSON.parse(posts[0] ?? "{}").wardensec.target_id).toBe("C-0000000c");
    }
    const sent: string[] = [];
    const page = (phase: typeof f) =>
      mailRun({
        profile: "full",
        state: "COMPLETE",
        finished: iso(L.t),
        counts,
        findings: unknown ? [] : triggerFindings(findings),
        license: watchScopeWords(phase.watch, true),
        watchReduced: pageWatchWarning(phase.watch),
        notices: [],
        defendEnables: [],
        frame: { install_seal: null },
        gate: { packs: ["core"], canaries: [] },
        topic: {
          topicArn: noticeTopicArn("aws", "us-west-2", "111122223333"),
          publish: (_arn, _subject, message) => {
            sent.push(message);
            return Promise.resolve();
          },
        },
        log: createObsLogger({ level: "silent" }),
      });
    if (kind === "checkpoint" && f.watch) {
      const firstCold = { ...f.watch, projection: null, later: 0 };
      expect(pageWatchWarning(firstCold)).toBe(true);
      expect(pageWatchWarning(firstCold)).toBe(false);
      expect(pageWatchWarning(f.watch)).toBe(true);
      expect(pageWatchWarning(firstCold)).toBe(false);
    }
    await page(f);
    expect(sent).toHaveLength(1);
    expect(sent[0]).toContain(cold ? "Detection is reduced to the core rules" : "Watch coverage is stale");
    expect(sent[0]).toContain(cold || unknown ? "checkpoint" : kind);
    if (!cold) expect(sent[0]?.replace(/\s+/g, " ")).toContain(laterWords);
    if (unknown && f.watch?.projection) {
      const allDigits = `${"1234567890".repeat(6)}1234`;
      const forced = {
        ...f.watch,
        projection: { ...f.watch.projection, head: { ...f.watch.projection.head, hash: allDigits } },
      };
      const forcedSent: string[] = [];
      const statements = await mailRun({
        profile: "full",
        state: "COMPLETE",
        finished: iso(L.t),
        counts,
        findings: [],
        license: watchScopeWords(forced, true),
        watchReduced: true,
        notices: [],
        defendEnables: [],
        frame: { install_seal: null },
        gate: { packs: ["core"], canaries: [] },
        topic: {
          topicArn: noticeTopicArn("aws", "us-west-2", "111122223333"),
          publish: (_arn, _subject, message) => {
            forcedSent.push(message);
            return Promise.resolve();
          },
        },
        log: createObsLogger({ level: "silent" }),
      });
      expect(statements).toMatchObject([{ outcome: "delivered", withheld: false }]);
      expect(forcedSent).toHaveLength(1);
      expect(forcedSent[0]).toContain("Watch coverage is stale, from record 2 (1234_5678_9012)");
      expect(forcedSent[0]?.replace(/\s+/g, " ")).toContain(laterWords);
    }
    if (cold) {
      await page(await run(true));
      expect(sent).toHaveLength(1);
    }
  });
});

describe("the license findings, by state and by day", () => {
  const T = Date.UTC(2027, 0, 10, 12);
  const at = (ms: number): Now => ({ early: ms, late: ms });
  const status = (expires: number, now: number): LicenseStatus =>
    licenseStatus(
      [
        {
          text: mint({ plan: "defend-early", features: ["watch", "defend"], issued: T - 300 * DAY, expires }),
          position: 0,
        },
      ],
      TEST_KEYS,
      { genesis_hub_account_id: ACCOUNT, sts_account_id: ACCOUNT },
      at(now),
    ).status;
  const FAR = Date.UTC(2030, 0, 1);

  it("LICENSE_EXPIRING opens anew at 30, 14, 7 and 1 days, and is low", () => {
    const expires = T + 60 * DAY;
    const subjects = [31, 30, 20, 14, 8, 7, 2, 1].map((left) => {
      const now = expires - left * DAY;
      const s = status(expires, now);
      return licenseSignals(s, at(now), ACCOUNT, FAR).map((x) => x.subject ?? "");
    });
    expect(subjects).toEqual([
      [],
      ["expiring-30"],
      ["expiring-30"],
      ["expiring-14"],
      ["expiring-14"],
      ["expiring-7"],
      ["expiring-7"],
      ["expiring-1"],
    ]);
    expect(selfCodeSpec("LICENSE_EXPIRING").band).toEqual(["low", "low"]);
  });

  // A short licence is not "expiring soon" on its first day: the notice opens at the lesser of 30 days and a third of the
  // licence's term, so a 30-day licence warns from 10 days left, and a year's licence still from 30.
  it("LICENSE_EXPIRING waits for the lesser of 30 days and a third of the licence's term", () => {
    const issued = T;
    const expires = T + 30 * DAY;
    const short = (left: number) => {
      const now = expires - left * DAY;
      const s = licenseStatus(
        [{ text: mint({ plan: "trial", features: ["watch"], issued, expires }), position: 0 }],
        TEST_KEYS,
        { genesis_hub_account_id: ACCOUNT, sts_account_id: ACCOUNT },
        at(now),
      ).status;
      return licenseSignals(s, at(now), ACCOUNT, FAR).map((x) => x.subject ?? "");
    };
    expect(short(30)).toEqual([]);
    expect(short(11)).toEqual([]);
    expect(short(10)).toEqual(["expiring-14"]);
    expect(short(7)).toEqual(["expiring-7"]);
  });

  // A licence shorter than three days still warns on its last day: the notice opens at least one day before expiry.
  it("LICENSE_EXPIRING still fires on the last day of a licence shorter than three days", () => {
    const issued = T;
    const expires = T + 2 * DAY;
    const left = (ms: number) => {
      const now = expires - ms;
      const s = licenseStatus(
        [{ text: mint({ plan: "trial", features: ["watch"], issued, expires }), position: 0 }],
        TEST_KEYS,
        { genesis_hub_account_id: ACCOUNT, sts_account_id: ACCOUNT },
        at(now),
      ).status;
      return licenseSignals(s, at(now), ACCOUNT, FAR).map((x) => x.subject ?? "");
    };
    expect(left(36 * 3_600_000)).toEqual([]);
    expect(left(12 * 3_600_000)).toEqual(["expiring-1"]);
  });

  it("expired and unlicensed are lines, never findings", () => {
    const expired = status(T - DAY, T);
    expect(expired.state).toBe("expired");
    expect(licenseSignals(expired, at(T), ACCOUNT, FAR)).toEqual([]);
    expect(licenseSignals({ state: "unlicensed" }, at(T), ACCOUNT, FAR)).toEqual([]);
  });

  it("LICENSE_KEYS_HORIZON (low) appears 90 days before this release's key horizon, in every state", () => {
    const horizon = T + 90 * DAY;
    expect(licenseSignals({ state: "unlicensed" }, at(T - DAY), ACCOUNT, horizon)).toEqual([]);
    expect(licenseSignals({ state: "unlicensed" }, at(T), ACCOUNT, horizon)).toEqual([
      { code: "LICENSE_KEYS_HORIZON", account: ACCOUNT, subject: "license-keys" },
    ]);
    // A key list with no horizon cannot verify anything: that is LICENSE_INVALID (keys_unusable), not this.
    expect(licenseSignals({ state: "unlicensed" }, at(T), ACCOUNT, null)).toEqual([]);
    expect(selfCodeSpec("LICENSE_KEYS_HORIZON").band).toEqual(["low", "low"]);
  });
});

describe("the console shows the same license", () => {
  const NOW_MS = Date.parse("2026-09-12T10:00:00Z");
  const now: Now = { early: NOW_MS, late: NOW_MS };
  const summary = {
    license_id: "00000000-0000-4000-8000-000000000001",
    kid: "wd1-6540bc2b7d5f5437",
    plan: "defend-early",
    hub_account_id: null,
    issued_at: "2026-09-01T00:00:00Z",
    not_before: "2026-09-01T00:00:00Z",
    expires_at: "2026-09-24T00:00:00Z",
  };

  it("puts the pill on every page, the banner on every page while watching only, and /license behind it", async () => {
    const h = await consoleHarness();
    h.deps.license = async () => ({
      status: { state: "expiring", position: 0, license: summary, features: ["watch", "defend"] },
      now,
    });
    const home = await h.get("viewer@example.com", "/");
    expect(home.body).toContain('href="/settings#licence"');
    expect(home.body).toContain("License expires in 12 days");
    expect(home.body).not.toContain("watching only");

    h.deps.license = async () => ({ status: { state: "unlicensed" }, now });
    for (const path of ["/", "/findings", "/runs"]) {
      const page = await h.get("viewer@example.com", path);
      expect(page.body, path).toContain("Unlicensed: watching only");
      expect(page.body, path).toContain(
        "Warden keeps watching without a license. Changes to what it watches or does need one. Keys, approvers, stops and vetoes always work.",
      );
    }
    const lic = await h.get("viewer@example.com", "/settings");
    expect(lic.status).toBe(200);
    expect(lic.body).toContain(
      "Every license, including the free Watch license, allows signed changes to Warden&#39;s settings. Defend actions need a Defend license. Warden keeps watching in every license state.",
    );
  });

  it("a license it cannot read is said as such, never as unlicensed", async () => {
    const h = await consoleHarness();
    h.deps.license = () => Promise.reject(new Error("AccessDenied"));
    const home = await h.get("viewer@example.com", "/");
    expect(home.body).toContain("License not read");
    expect(home.body).not.toContain("Unlicensed");
    expect(home.body).not.toContain("keeps watching without a license");
  });
});
