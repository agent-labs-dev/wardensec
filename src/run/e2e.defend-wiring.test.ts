import { gzipSync } from "node:zlib";
import { describe, expect, it, vi } from "vitest";
import { A17_READBACK_TAG, a17ReadbackRecord } from "../authority/kernel/genesiscarry.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { FoldClock } from "../authority/time.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { targetArns } from "../defend/who-can-change.js";
import { createObsLogger } from "../log.js";
import { stateKeys } from "../model/manifest.js";
import { decodeTelemetry } from "../obs/telemetry.js";
import { a17PathRecord } from "../selfcheck/defend-reads.js";
import { StateStore } from "../state/s3.js";
import { DAY, keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { ledgerSources, TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS, testLicense } from "../testing/authority-run.js";
import { fixtureDeploymentPath } from "../testing/defend-targets.js";
import {
  CLUSTER_ARN,
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  HOME_REGION,
  HUB,
  installAwsMocks,
  makeOfflineEstate,
} from "./__fixtures__/estate.js";
import { compositionOf } from "./composition.js";
import { awsliteDefendTrail } from "./defend-trail.js";
import { deployedStageSeams, type RunResult, runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";
import type { StageDeps } from "./steps/common.js";

// Defend's proof on the production path. A whole scanner run over the offline estate, with Defend on in the authority
// fold (genesis carried it and the A17 readback is on the hub role), reaches the proof through the collection step's
// wrapper (collect_aws.ts defendChecksAfter), not a constructed input: the verifier's silence (an echo group with no
// healthy tick) becomes a DEFEND_VERIFIER_SILENT self finding, the Defend receipts reach the board's self-check list,
// and the run ledger record carries the tick age. Removing the wrapper, the receipts in analyse.ts or the anchor in
// persist_post.ts fails this test.

vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});

const TIMEOUT = 120_000;

// Run 2 of the fallback case: the audit throws on an entry it does not expect, so the proof gives no result.
const audit = vi.hoisted(() => ({ fail: false }));
vi.mock("../defend/audit.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../defend/audit.js")>();
  return {
    ...real,
    evaluateDefendAudit: (...args: Parameters<typeof real.evaluateDefendAudit>) => {
      if (audit.fail) throw new Error("an undo ledger entry the audit does not read");
      return real.evaluateDefendAudit(...args);
    },
  };
});

function world(on: boolean, defendTrail?: StageDeps["defendTrail"], generation?: "1" | "2" | null) {
  const estate = makeOfflineEstate();
  const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  const L = new Ledger(HUB, config.config.instance_id);
  L.t = estate.clock.now() - 2 * DAY;
  const defend: Record<string, Json> = {
    classes: ["identity", "contain"],
    scope: { accounts: [HUB], clusters: [CLUSTER_ARN] },
    hold: [{ account_id: HUB, mode: "account" }],
    release_keyset_sha256: "9".repeat(64),
    settings: { breakglass: [{ arn: `arn:aws:iam::${HUB}:role/Admin`, unique_id: "AROAEXAMPLEEXAMPLE01" }] },
  };
  const g = L.genesis([newKey(keeperId(1))], undefined, {
    license: testLicense({ hub: HUB, issued: L.t - DAY, expires: L.t + 300 * DAY, features: ["watch", "defend"] }),
    ...(on ? { defend } : {}),
  });
  const sources = ledgerSources(L);
  const run = async (index: number): Promise<RunResult> => {
    installAwsMocks(estate.clock, estate.scenario);
    return await runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      clock: estate.clock,
      random: deterministicRandom(`defend-wiring-${index}`),
      ...buildStages({
        ...estate.deps(index),
        ...(generation === undefined
          ? {}
          : {
              hubDeploymentStack: () =>
                generation === null
                  ? Promise.reject(new Error("unread"))
                  : Promise.resolve({ parameters: { DeployRoleSuffix: generation === "2" ? "V2" : "" } }),
            }),
        ...(defendTrail === undefined ? {} : { defendTrail }),
        // The hub role carries A17's readback tag for this genesis, as setup's last step leaves it.
        authority: () => (signal) => {
          const s = sources(signal);
          return {
            ...s,
            tags: {
              roleTags: async () => ({
                ...(await s.tags.roleTags()),
                [A17_READBACK_TAG]: a17ReadbackRecord(g.hash) as string,
              }),
            },
          };
        },
        authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
      }),
    });
  };
  const ledger = (): Record<string, unknown>[] => {
    const out: Record<string, unknown>[] = [];
    for (const events of estate.group.streams.values())
      for (const message of events) {
        try {
          const v = JSON.parse(message) as unknown;
          if (typeof v === "object" && v !== null && "chain_hash" in v) out.push(v as Record<string, unknown>);
        } catch {
          // not a ledger record
        }
      }
    return out;
  };
  // The run record's telemetry, as the run stored it.
  const unread = (r: RunResult) => {
    const bytes = estate.bucket.objects.get(
      stateKeys.telemetry({ instance_id: config.config.instance_id, profile: "full" }, r.run_id),
    );
    if (bytes === undefined) throw new Error("the run wrote its telemetry");
    const decoded = decodeTelemetry(bytes);
    if (!decoded.ok) throw new Error(`telemetry did not decode: ${decoded.reason}`);
    return decoded.record.integrity.defend_unread;
  };
  return { estate, run, ledger, unread, instance: config.config.instance_id };
}

const silent = (r: RunResult) =>
  r.artifacts.findings.filter((f) => f.rule_id === "V-025" && String(f.facts.code) === "DEFEND_VERIFIER_SILENT");

describe("Defend's proof, wired into a whole run", () => {
  it.each(["1", "2", null] as const)(
    "defendChecksAfter compares only the installed generation %s",
    async (generation) => {
      audit.fail = false;
      const w = world(true, undefined, generation);
      const at = {
        partition: "aws",
        region: HOME_REGION,
        account: HUB,
        install: w.instance,
        ...(generation === "2" ? { deployRoleSuffix: "V2" as const } : {}),
      };
      const path = fixtureDeploymentPath(at);
      const record = a17PathRecord(
        new Date(w.estate.clock.now()).toISOString(),
        [path.deployRoleArn],
        null,
        targetArns(path),
      );
      const read = StateStore.prototype.getBytes;
      const spy = vi.spyOn(StateStore.prototype, "getBytes").mockImplementation(function (
        this: StateStore,
        key,
        ...rest
      ) {
        return key === stateKeys.a17Path(w.instance)
          ? Promise.resolve(Buffer.from(JSON.stringify(record)))
          : read.call(this, key, ...rest);
      });
      try {
        const result = await w.run(1);
        const c = compositionOf(result.artifacts);
        expect(c.deployRoleGeneration).toBe(generation);
        const compared = c.defend?.receipts.find((r) => r.code === "DEFEND_PATH_CHANGED");
        expect(compared, JSON.stringify(compared)).toMatchObject({
          status: generation === null ? "unobserved" : "complete",
        });
        if (generation === null) {
          expect(JSON.stringify(compared)).toContain("hub deploy role could not be read");
          expect(c.defend?.path).toBeNull();
        } else expect(c.defend?.path).toMatchObject({ at_signed: 0 });
      } finally {
        spy.mockRestore();
      }
    },
    TIMEOUT,
  );
  it(
    "with Defend on and a silent verifier: DEFEND_VERIFIER_SILENT is raised and the record carries the tick age; a run whose proof gives no result holds it, never resolves it",
    async () => {
      audit.fail = false;
      const w = world(true);
      const first = await w.run(1);
      // The first run is the baseline's: the finding is raised and open (BASELINE), never resolved.
      expect(silent(first).map((f) => f.state)).toEqual(["BASELINE"]);
      const defendBlocks = w.ledger().flatMap((r) => (r.defend === undefined ? [] : [r.defend])) as {
        tick_age_s: unknown;
      }[];
      expect(defendBlocks.length).toBeGreaterThan(0);
      expect(defendBlocks.every((d) => typeof d.tick_age_s === "number")).toBe(true);
      // Run 2: the proof throws. Yesterday's critical finding is held by the unobserved receipts (analyse.ts), not
      // resolved with no proof.
      audit.fail = true;
      w.estate.clock.advance(DAY);
      const second = await w.run(2);
      audit.fail = false;
      const held = silent(second);
      expect(held).toHaveLength(1);
      expect(held[0]?.state).not.toBe("RESOLVED");
      // The record says the checks did not run, so Health cannot read it as Defend off.
      expect(w.unread(second)).toEqual({ read: "ledger", reason: "ReadFailed" });
    },
    TIMEOUT,
  );

  it(
    "with Defend off: no Defend silence is raised and the record carries no Defend block",
    async () => {
      audit.fail = false;
      const w = world(false);
      const r = await w.run(1);
      expect(silent(r)).toEqual([]);
      expect(w.ledger().some((x) => x.defend !== undefined)).toBe(false);
      expect(w.unread(r)).toBeUndefined();
    },
    TIMEOUT,
  );
});

// the audit's trail on the production path. The lane's objects (gzip ndjson as the drain writes them) are the only
// thing stood in for; the wrapper, the collector, the audit, the receipts and the rules are real.
describe("Defend's audit reads the trail of Defend's sessions in a whole run", () => {
  it("the deployed run reads the trail through the lane and CloudTrail seam", () => {
    expect(deployedStageSeams().defendTrail).toBe(awsliteDefendTrail);
  });

  it(
    "a Defend-role write with no undo ledger entry in the lane becomes a DEFEND_UNLEDGERED_WRITE finding",
    async () => {
      audit.fail = false;
      const at = { now: 0 };
      const lane = {
        list: (prefix: string) => {
          const d = new Date(at.now - 30 * 60_000).toISOString();
          const key = `events/${d.slice(0, 4)}/${d.slice(5, 7)}/${d.slice(8, 10)}/${d.slice(11, 13)}/${d.slice(0, 4)}${d.slice(5, 7)}${d.slice(8, 10)}T${d.slice(11, 13)}${d.slice(14, 16)}${d.slice(17, 19)}Z-0000abcd-1.ndjson.gz`;
          return Promise.resolve(key.startsWith(prefix) ? [key] : []);
        },
        get: () => {
          const detail = {
            eventVersion: "1.09",
            eventID: "00000000-0000-4000-8000-000000000001",
            eventTime: new Date(at.now - 40 * 60_000).toISOString(),
            eventSource: "iam.amazonaws.com",
            eventName: "AttachRolePolicy",
            awsRegion: "us-east-1",
            requestID: "req-rogue",
            readOnly: false,
            recipientAccountId: HUB,
            userIdentity: {
              type: "AssumedRole",
              accessKeyId: "ASIAROGUEROGUEROGUE9",
              sessionContext: {
                sessionIssuer: {
                  type: "Role",
                  arn: `arn:aws:iam::${HUB}:role/Wardensec-Defend-Act`,
                  accountId: HUB,
                  userName: "Wardensec-Defend-Act",
                },
                sourceIdentity: "wd-defend-0123456789abcdef0123456789abcdef",
              },
            },
          };
          const line = JSON.stringify({
            v: 1,
            queue: "lane",
            message_id: "m-1",
            sent_ms: null,
            omitted: [],
            event: { account: HUB, region: "us-east-1", detail },
          });
          return Promise.resolve(gzipSync(Buffer.from(`${line}\n`, "utf8")));
        },
      };
      const w = world(true, () => ({ lane, lookup: async () => null }));
      // A Defend that never acted: the undo ledger reads, and holds no entry for the write's key.
      w.estate.scenario.emptyDefendLedger = true;
      at.now = w.estate.clock.now();
      const r = await w.run(1);
      const unledgered = r.artifacts.findings.filter(
        (f) => f.rule_id === "V-025" && String(f.facts.code) === "DEFEND_UNLEDGERED_WRITE",
      );
      expect(unledgered.map((f) => f.account)).toEqual([HUB]);
    },
    TIMEOUT,
  );
});
