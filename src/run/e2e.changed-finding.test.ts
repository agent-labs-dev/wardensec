import { describe, expect, it, vi } from "vitest";
import { HEADER_FIELDS } from "../authority/kernel/body.js";
import { type FoldState, fold } from "../authority/kernel/fold.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { FoldClock } from "../authority/time.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { draftAcceptClass, draftSuppress, type ExceptionDraftOutcome } from "../console/authority/exceptions.js";
import { createObsLogger } from "../log.js";
import { eidFor, type Finding, stateKeys } from "../model/index.js";
import { materialAhashOf } from "../policy/bind.js";
import { reportHash } from "../state/chain.js";
import { DAY, HOUR, keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { ledgerSources, TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS, testLicense } from "../testing/authority-run.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  HUB,
  installAwsMocks,
  makeOfflineEstate,
} from "./__fixtures__/estate.js";
import { compositionOf } from "./composition.js";
import { type RunResult, runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";

// Whole daily scans over the offline estate with a signed ledger. The policy behind a finding changes, so the board marks
// the finding CHANGED and lists what changed. After that the finding takes another state: it is fixed, or an approver
// has quieted it with the console's own draft. The scan must still store its findings, so that the next one compares
// with it.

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

const APPROVER = keeperId(1);
const GITHUB = "token.actions.githubusercontent.com";
const TIMEOUT = 240_000;

const roleId = (name: string) => `AROA${name.toUpperCase()}`.padEnd(21, "0");

// A trust that lets the workflows of one GitHub repository assume the role.
const github = (repository: string) => ({
  Effect: "Allow",
  Principal: { Federated: `arn:aws:iam::${HUB}:oidc-provider/${GITHUB}` },
  Action: "sts:AssumeRoleWithWebIdentity",
  Condition: {
    StringEquals: { [`${GITHUB}:aud`]: "sts.amazonaws.com" },
    StringLike: { [`${GITHUB}:sub`]: `repo:my-org/${repository}:*` },
  },
});
const outsideAccount = {
  Effect: "Allow",
  Principal: { AWS: "arn:aws:iam::999999999999:root" },
  Action: "sts:AssumeRole",
};

const role = (name: string, statement: object) => ({
  RoleName: name,
  RoleId: roleId(name),
  Arn: `arn:aws:iam::${HUB}:role/${name}`,
  Path: "/",
  CreateDate: new Date("2022-01-01T00:00:00Z"),
  AssumeRolePolicyDocument: encodeURIComponent(JSON.stringify({ Version: "2012-10-17", Statement: [statement] })),
  AttachedManagedPolicies: [],
  RolePolicyList: [],
  InstanceProfileList: [],
});

function install() {
  const estate = makeOfflineEstate();
  const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  const ledger = new Ledger(HUB, config.config.instance_id);
  ledger.t = estate.clock.now() - HOUR;
  const key = newKey(APPROVER);
  ledger.genesis([key], undefined, {
    license: testLicense({ hub: HUB, issued: ledger.t - DAY, expires: ledger.t + 300 * DAY, features: ["watch"] }),
  });
  let scans = 0;
  return {
    // The daily scan of this estate, `days` after the last one.
    scan(roles: ReturnType<typeof role>[], days = 1): Promise<RunResult> {
      scans += 1;
      if (scans > 1) estate.clock.advance(days * DAY);
      estate.scenario.iamRoles = roles;
      installAwsMocks(estate.clock, estate.scenario);
      const stages = buildStages({
        ...estate.deps(scans),
        authority: () => ledgerSources(ledger, () => ({})),
        authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
      });
      return runLifecycle({
        config,
        log: createObsLogger({ level: "silent" }),
        env: { ...ENV, WARDEN_RELEASE_SHA256: "a".repeat(64), WARDEN_KERNEL_SHA256: "b".repeat(64) },
        paths,
        clock: estate.clock,
        random: deterministicRandom(`changed-finding-${scans}`),
        ...stages,
      });
    },
    // Signs what the console drafts for a finding on the newest board.
    sign(draft: (state: FoldState, now: Date) => ExceptionDraftOutcome): void {
      ledger.t = estate.clock.now();
      const out = draft(fold(ledger.input(), ledger.now()), new Date(ledger.t + 30_000));
      if (!out.ok) throw new Error(out.refusal);
      const body = Object.entries(JSON.parse(out.exception.draft.text) as Record<string, Json>);
      const own = Object.fromEntries(body.filter(([k]) => !(HEADER_FIELDS as readonly string[]).includes(k)));
      ledger.put(out.exception.draft.kind, APPROVER, own, { key });
    },
    // What the scan left for the next one: its state, and whether its findings are in the state bucket.
    left: (run: RunResult) => ({
      state: run.state,
      findings_stored: estate.bucket.objects.has(
        stateKeys.findings({ instance_id: config.config.instance_id, profile: "full" }, run.run_id),
      ),
    }),
  };
}

function trustFinding(run: RunResult, name: string): Finding {
  const eid = eidFor("iam.role", HUB, "global", roleId(name));
  const f = run.artifacts.findings.find((x) => x.rule_id === "V-009" && x.evidence[0]?.ref === eid);
  if (f === undefined) throw new Error(`no finding on ${name}`);
  return f;
}

const boardOf = (run: RunResult) => ({
  run_id: run.run_id,
  report_hash: reportHash(run.artifacts.findings),
  findings: run.artifacts.findings,
});

const STORED = { state: "COMPLETE", findings_stored: true };

describe("a daily scan in which a finding leaves the state CHANGED", () => {
  // The finding cites the whole trust policy, and a finding lists at most 50 changes. The list of principals is kept in
  // the order of their accounts, so one new role of the lowest account moves the 50 roles behind it: more than 50 changes
  // in a policy of 1,977 characters, which is under the AWS default limit of 2,048.
  it(
    "fixed after a policy change of more than 50 fields: the scan ends, stores its findings and sends its summary",
    async () => {
      const t = install();
      const accounts = ["999999999999", "444444444444", "555555555555", "222222222222", "333333333333"];
      const partners = ["ci", "ops", "qa", "web", "api", "dba", "sre", "ml", "etl", "iac"].flatMap((name) =>
        accounts.map((account) => `arn:aws:iam::${account}:role/${name}`),
      );
      const trusting = (outside: string[]) =>
        role("partners", { Effect: "Allow", Principal: { AWS: outside }, Action: "sts:AssumeRole" });
      await t.scan([trusting(partners)]);
      const second = await t.scan([trusting(["arn:aws:iam::111111111111:role/new", ...partners])]);
      expect(trustFinding(second, "partners").change_elided).toBeGreaterThan(0);
      expect(t.left(second)).toEqual(STORED);

      // The owner deletes that role. Another role is new on the same day.
      const third = await t.scan([role("vendor", outsideAccount)]);
      expect(trustFinding(third, "partners").state).toBe("RESOLVED");
      expect(trustFinding(third, "vendor").state).toBe("NEW");
      expect.soft(t.left(third)).toEqual(STORED);
      expect.soft(third.steps.find((s) => s.name === "persist_post")?.note).toBe("posted");

      const fourth = await t.scan([role("vendor", outsideAccount)]);
      expect.soft(t.left(fourth)).toEqual(STORED);
      expect.soft(compositionOf(fourth.artifacts).baseline?.run_id).toBe(third.run_id);
      expect(trustFinding(fourth, "vendor").state).toBe("PERSISTING");
    },
    TIMEOUT,
  );

  it(
    "quieted by 'Accept all like this' before the change: the scan stores its findings",
    async () => {
      const t = install();
      const first = await t.scan([role("ci", github("app"))]);
      const finding = trustFinding(first, "ci");
      t.sign((state, now) =>
        draftAcceptClass(state, { finding, basis: boardOf(first), days: 60, note: "CI", actor: APPROVER }, now),
      );
      const second = await t.scan([role("ci", github("app"))], 2);
      expect(trustFinding(second, "ci").state).toBe("SUPPRESSED");
      expect(t.left(second)).toEqual(STORED);

      // The repository was renamed, and the trust now names the new one. Another role is new on the same day.
      const roles = [role("ci", github("app-renamed")), role("vendor", outsideAccount)];
      const third = await t.scan(roles);
      expect(trustFinding(third, "ci").state).toBe("SUPPRESSED");
      expect(trustFinding(third, "vendor").state).toBe("NEW");
      expect.soft(t.left(third)).toEqual(STORED);

      const fourth = await t.scan(roles);
      expect.soft(t.left(fourth)).toEqual(STORED);
      expect.soft(compositionOf(fourth.artifacts).baseline?.run_id).toBe(third.run_id);
      expect(trustFinding(fourth, "vendor").state).toBe("PERSISTING");
    },
    TIMEOUT,
  );

  it(
    "quieted by 'Not a problem' again once the change is taken back: the scan stores its findings",
    async () => {
      const t = install();
      const first = await t.scan([role("ci", github("app"))]);
      const finding = trustFinding(first, "ci");
      const byEid = (eid: string) => first.artifacts.evidence.find((e) => e.eid === eid);
      const ahash = materialAhashOf(finding, { byEid });
      t.sign((state, now) =>
        draftSuppress(state, { finding, ahash, basis: boardOf(first), days: 30, note: "CI", actor: APPROVER }, now),
      );
      const second = await t.scan([role("ci", github("app"))], 2);
      expect(trustFinding(second, "ci").state).toBe("SUPPRESSED");
      expect(t.left(second)).toEqual(STORED);

      const changed = await t.scan([role("ci", github("test"))]);
      expect(trustFinding(changed, "ci").state).toBe("CHANGED");
      expect(t.left(changed)).toEqual(STORED);

      const back = await t.scan([role("ci", github("app"))]);
      expect(trustFinding(back, "ci").state).toBe("SUPPRESSED");
      expect(t.left(back)).toEqual(STORED);
    },
    TIMEOUT,
  );
});
