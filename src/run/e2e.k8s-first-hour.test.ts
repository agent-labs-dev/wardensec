import { describe, expect, it, vi } from "vitest";
import { FoldClock } from "../authority/time.js";
import { readSnapshot } from "../console/model/cases.js";
import type { Case, CaseInput } from "../intel/casefile.js";
import { restsOnAct } from "../intel/cases.js";
import type { EvidenceStore } from "../intel/store.js";
import { CaseIndex, type CaseIndexEntry } from "../model/case-index.js";
import type { Finding } from "../model/finding.js";
import { stateKeys } from "../model/index.js";
import { seededRng } from "../normalise/__fixtures__/ctx.js";
import { DashboardInput } from "../render/dashboard-types.js";
import { keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { ledgerSources, TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS, testLicense } from "../testing/authority-run.js";
import { HUB, makeOfflineEstate } from "./__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "./__fixtures__/live-runs.js";

// A healthy new install on a small cluster through its first hour: the first full run reads the cluster's audit log
// after the first signature, where the cluster's own node keeps calling the API from its instance and EKS's add-on
// manager installs an add-on's DaemonSet as a principal of EKS's own account. Neither is anyone's act to look at. Its
// hostile twins are: the node's identity used from an address no instance holds, and a DaemonSet written by an
// identity of the account nobody declared.

const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const TIMEOUT = 240_000;
// Fixture addresses and accounts only.
const NODE_ADDRESS = "10.0.1.17";
const OUTSIDE_ADDRESS = "203.0.113.50";
const REPLACED_ADDRESS = "10.0.2.9";
const EKS_ACCOUNT = "210987654321";
const NODE_ROLE = `arn:aws:iam::${HUB}:role/app-role`;

const insights = (ms: number): string => new Date(ms).toISOString().replace("T", " ").replace("Z", "");

// The kubelet's requests as the daily node query groups them: one row per name, address and role.
function nodeRow(from: string, at: number, name = "ip-10-0-1-17.ec2.internal"): Record<string, string> {
  return {
    "user.username": `system:node:${name}`,
    "sourceIPs.0": from,
    iam_mapped: "1",
    impersonated: "0",
    iam_arn: NODE_ROLE,
    n: "1800",
    first: insights(at),
    last: insights(at + 20 * MIN),
  };
}

// A DaemonSet patch as the daily classes query groups it.
function daemonSetWrite(user: string, arn: string, at: number): Record<string, string> {
  return {
    "user.username": user,
    verb: "patch",
    "objectRef.apiGroup": "apps",
    "objectRef.resource": "daemonsets",
    "objectRef.namespace": "amazon-guardduty",
    "annotations.authorization.k8s.io/decision": "allow",
    "responseStatus.code": "200",
    has_credential: "0",
    bound: "0",
    impersonated: "0",
    aws_auth: "0",
    controller_manager: "0",
    scheduler: "0",
    apiserver: "0",
    iam_mapped: "1",
    pod_bound: "0",
    iam_arn: arn,
    n: "2",
    sources: "1",
    first: insights(at),
    last: insights(at + MIN),
  };
}

const built: { label: string; cases: Case[]; store: EvidenceStore }[] = [];
let label = "";
vi.mock("../intel/casefile.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../intel/casefile.js")>();
  return {
    ...real,
    buildCases: (inputs: readonly CaseInput[], store: EvidenceStore) => {
      const cases = real.buildCases(inputs, store);
      built.push({ label, cases, store });
      return cases;
    },
  };
});
// What each run handed the digest as made by its own rules.
const digestMade: (ReadonlySet<string> | undefined)[] = [];
vi.mock("./digest.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("./digest.js")>();
  return {
    ...real,
    buildDigestInput: (args: Parameters<typeof real.buildDigestInput>[0]) => {
      digestMade.push(args.made);
      return real.buildDigestInput(args);
    },
  };
});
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

interface Read {
  readonly label: string;
  readonly board: DashboardInput;
  readonly findings: readonly Finding[];
  readonly index: readonly CaseIndexEntry[];
  readonly cases: readonly Case[];
  readonly now: string;
}

// Genesis, then the first full run over the hour after it, then the first hourly check.
async function firstHour(hostile: boolean): Promise<Read[]> {
  const estate = makeOfflineEstate();
  estate.scenario.nodeAddress = NODE_ADDRESS;
  const L = new Ledger(HUB, LIVE_INSTANCE);
  L.t = estate.clock.now() - 40 * MIN;
  L.genesis([newKey(keeperId(1))], undefined, {
    license: testLicense({ hub: HUB, issued: L.t - DAY, expires: L.t + 300 * DAY, features: ["watch", "defend"] }),
  });
  const after = L.t + 5 * MIN;
  estate.scenario.eksAudit = {
    node_identity: [
      nodeRow(NODE_ADDRESS, after),
      // A node the group replaced since: its instance is gone, its name still carries the address it called from.
      nodeRow(REPLACED_ADDRESS, after - 20 * MIN, "ip-10-0-2-9.ec2.internal"),
      ...(hostile ? [nodeRow(OUTSIDE_ADDRESS, after)] : []),
    ],
    audit_classes: [
      daemonSetWrite("eks:addon-manager", `arn:aws:iam::${EKS_ACCOUNT}:role/eks-addon-manager`, after),
      ...(hostile ? [daemonSetWrite("ops-person", `arn:aws:iam::${HUB}:role/ops-person`, after + 2 * MIN)] : []),
    ],
  };
  const deps = {
    authority: () => ledgerSources(L, () => ({})),
    authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
    gateAuthority: () => ledgerSources(L, () => ({})),
    gateClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
  };
  const reads: Read[] = [];
  const read = async (name: string, index: number, opts: { profile?: "log"; again?: boolean }) => {
    label = `${hostile ? "hostile" : "healthy"} ${name}`;
    const run = await liveRun(estate, index, { deps, ...opts });
    const raw = estate.bucket.getJson(
      stateKeys.runCases({ instance_id: LIVE_INSTANCE, profile: opts.profile ?? "full" }, run.run_id),
    );
    const snap = readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
    if (!snap.ok) throw new Error(`snapshot: ${snap.path}`);
    const scope = { instance_id: LIVE_INSTANCE, profile: opts.profile ?? ("full" as const) };
    reads.push({
      label: name,
      board: DashboardInput.parse(estate.bucket.getJson(stateKeys.dashboardRunInput(scope, run.run_id))),
      findings: run.artifacts.findings,
      index: raw === undefined || raw === null ? [] : CaseIndex.parse(raw).cases,
      cases: built.filter((b) => b.label === label).at(-1)?.cases ?? [],
      now: snap.value.now.state,
    });
  };
  await read("first full run", 1, {});
  estate.clock.advance(HOUR);
  await read("first hourly check", 2, { profile: "log", again: true });
  estate.clock.advance(HOUR);
  await read("second hourly check", 3, { profile: "log", again: true });
  return reads;
}

const kube = (fs: readonly Finding[], rule: string) => fs.filter((f) => f.rule_id === rule && f.cluster !== undefined);
const resting = (r: Read, ids: ReadonlySet<string>) => r.cases.filter((c) => c.findings.some((id) => ids.has(id)));

describe("a healthy new install on a small cluster, through its first hour", () => {
  it(
    "the node's own requests and EKS's add-on manager are no finding and no case; the twins are High and a case",
    async () => {
      const healthy = await firstHour(false);
      const full = healthy[0] as Read;
      // The rules read the cluster: the add-on manager's write reached V-030 as the control plane's, the node's claim
      // reached V-029 and was held to the instance that holds its address.
      expect(kube(full.findings, "V-029").filter((f) => f.facts.code === "NODE_IDENTITY_OFF_NODE")).toEqual([]);
      expect(kube(full.findings, "V-030")).toEqual([]);
      // What the first scan reads of acts and changes it files as the install's baseline, so nothing it seeds is fresh.
      const acts = full.findings.filter((f) => f.mode !== "meta" && restsOnAct(f));
      expect(acts.length).toBeGreaterThan(0);
      expect(acts.filter((f) => f.state !== "BASELINE")).toEqual([]);
      expect(full.findings.filter((f) => f.mode === "diff" && f.state !== "BASELINE")).toEqual([]);
      for (const r of healthy) {
        expect({ run: r.label, cases: r.index.map((c) => c.case_id) }).toEqual({ run: r.label, cases: [] });
        expect({ run: r.label, now: r.now }).toEqual({ run: r.label, now: "watching" });
      }

      const hostile = await firstHour(true);
      const twin = hostile[0] as Read;
      const off = kube(twin.findings, "V-029").filter((f) => f.facts.code === "NODE_IDENTITY_OFF_NODE");
      expect(off.map((f) => [f.facts.reason, f.severity.assigned, f.facts.before_install ?? false])).toEqual([
        ["not_the_named_node", "high", false],
      ]);
      const drift = kube(twin.findings, "V-030");
      expect(drift.map((f) => [f.facts.code, f.facts.identity, f.severity.assigned])).toEqual([
        ["WORKLOAD_OUTSIDE_GITOPS", "iam_mapped", "high"],
      ]);
      for (const f of [...off, ...drift]) {
        const cases = resting(twin, new Set([f.finding_id as string]));
        expect({ rule: f.rule_id, cases: cases.length }).toEqual({ rule: f.rule_id, cases: 1 });
      }
      expect(twin.index.length).toBeGreaterThan(0);
    },
    TIMEOUT,
  );

  it(
    "a full scan's board never names what it carries from the one before by its own run's table",
    async () => {
      // The day's planted grants are filed, then gone by the next day: the second scan's board carries them RESOLVED,
      // with the first scan's handles.
      const estate = makeOfflineEstate();
      estate.scenario.plants = true;
      const scope = { instance_id: LIVE_INSTANCE, profile: "full" as const };
      // Both scans draw their handles from the same sequence, so the second's table holds the first's handles for
      // other things, as two runs' tables can on a real install.
      let last: Finding[] = [];
      const board = async (index: number) => {
        const deps = { handleRng: seededRng(29) };
        const run = await liveRun(estate, index, index === 1 ? { deps } : { deps, again: true });
        last = run.artifacts.findings;
        return DashboardInput.parse(estate.bucket.getJson(stateKeys.dashboardRunInput(scope, run.run_id)));
      };
      const first = await board(1);
      estate.scenario.plants = false;
      estate.clock.advance(DAY);
      const second = await board(2);
      // The mail is told the same: what this run made, its meta and late meta findings among them, and nothing carried.
      const made = digestMade.at(-1);
      const carried = new Set(["RESOLVED", "UNOBSERVED"]);
      const meta = last.filter((f) => f.mode === "meta" && !carried.has(f.state)).map((f) => f.fingerprint);
      expect(meta.length).toBeGreaterThan(0);
      expect(meta.filter((fp) => made?.has(fp) !== true)).toEqual([]);
      expect(last.filter((f) => f.state === "RESOLVED" && made?.has(f.fingerprint) === true)).toEqual([]);
      const before = new Map(first.findings.map((f) => [f.fid, f.resources]));
      // What the second scan made itself is named by its own table.
      const named = second.findings.filter((f) => f.state !== "RESOLVED" && f.resources.some((r) => r.name));
      expect(named.length).toBeGreaterThan(0);
      const resolved = second.findings.filter((f) => f.state === "RESOLVED" && before.has(f.fid));
      expect(resolved.length).toBeGreaterThan(0);
      // What it carries is named as the board before it named it, never by this run's table.
      const shownBefore = new Map(first.findings.map((f) => [f.fid, f.resources.map((r) => r.name)]));
      for (const f of resolved) {
        expect({ fid: f.fid, names: f.resources.map((r) => r.name) }).toEqual({
          fid: f.fid,
          names: shownBefore.get(f.fid),
        });
      }
    },
    TIMEOUT,
  );
});
