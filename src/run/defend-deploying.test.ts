import { CloudWatchLogsClient, FilterLogEventsCommand } from "@aws-sdk/client-cloudwatch-logs";
import { GetAccountAuthorizationDetailsCommand, GetRoleCommand, IAMClient } from "@aws-sdk/client-iam";
import { mockClient } from "aws-sdk-client-mock";
import { describe, expect, it } from "vitest";
import type { DefendConfig } from "../authority/kernel/kinds/defend.js";
import type { AccountId, Region } from "../model/index.js";
import type { SelfSignal } from "../rules/types.js";
import { DEFEND_DEPLOY_WINDOW_MS, defendDeploying } from "../selfcheck/defend-deploying.js";
import { type DefendCheckInput, runDefendChecks } from "./defend-checks.js";

// a fresh install's first full run read Defend while A17 and A17b were still creating it, and said a half-built
// Defend was drifted and silent. While the signed state's deployment is in flight those absences are one attention
// code; once Defend stands, or past the window, they raise as before, and a role that is there and wrong always does.

const HUB = "111111111111" as AccountId;
const HOME = "us-east-1" as Region;
const NOW = Date.parse("2026-11-07T14:40:00Z");
const VERIFIER = `arn:aws:iam::${HUB}:role/Wardensec-Defend-Verifier`;
const ONLY_VERIFIER = encodeURIComponent(
  JSON.stringify({
    Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Principal: { AWS: VERIFIER }, Action: "sts:AssumeRole" }],
  }),
);
const WIDE = encodeURIComponent(
  JSON.stringify({
    Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${HUB}:root` }, Action: "sts:AssumeRole" }],
  }),
);

const GENESIS: DefendConfig = {
  source: "genesis",
  by: null,
  since_ms: null,
  classes: ["identity", "contain"] as never,
  scope: { accounts: [HUB], clusters: [`arn:aws:eks:${HOME}:${HUB}:cluster/demo-eks`] },
  signed_scope: { accounts: [HUB], clusters: [`arn:aws:eks:${HOME}:${HUB}:cluster/demo-eks`] },
  hold: [{ account_id: HUB, mode: "account" }],
  release_keyset_sha256: "e".repeat(64),
  breakglass: [],
  protected: [],
  settings: {},
  settings_by: [],
};

interface World {
  /** Each Defend role's trust document; absent: the role is not there yet. */
  roles: Partial<Record<"Wardensec-Defend-Act" | "Wardensec-Defend-K8s", string>>;
  /** A healthy tick a minute ago. */
  ticked: boolean;
  /** When IAM created the hub's verifier role (A17's stack); null: not there. */
  verifierAt: number | null;
  /** When the verifier last wrote a healthy tick; absent: never. */
  tickAt?: number;
  profile: "full" | "log";
  getRoles?: string[];
}

function input(w: World): DefendCheckInput {
  const iam = new IAMClient({ region: HOME });
  mockClient(iam)
    .on(GetAccountAuthorizationDetailsCommand)
    .callsFake(() => ({
      IsTruncated: false,
      RoleDetailList: [
        ...Object.entries(w.roles).map(([name, doc], i) => ({
          RoleName: name,
          RoleId: `AROAEXAMPLE${i}`,
          Path: "/",
          Arn: `arn:aws:iam::${HUB}:role/${name}`,
          AssumeRolePolicyDocument: doc,
        })),
        ...(w.verifierAt === null
          ? []
          : [
              {
                RoleName: "Wardensec-Defend-Verifier",
                RoleId: "AROAVERIFIER",
                Path: "/",
                CreateDate: new Date(w.verifierAt),
              },
            ]),
      ],
      UserDetailList: [],
    }))
    .on(GetRoleCommand)
    .callsFake((q: { RoleName: string }) => {
      w.getRoles?.push(q.RoleName);
      if (q.RoleName === "Wardensec-Defend-Verifier" && w.verifierAt !== null)
        return { Role: { RoleName: q.RoleName, Path: "/", CreateDate: new Date(w.verifierAt) } };
      if (w.roles[q.RoleName as keyof World["roles"]] === undefined)
        throw Object.assign(new Error("no such role"), { name: "NoSuchEntityException" });
      return { Role: { RoleName: q.RoleName, Path: "/" } };
    });
  const logs = new CloudWatchLogsClient({ region: HOME });
  const tickAt = w.ticked ? NOW - 60_000 : w.tickAt;
  mockClient(logs)
    .on(FilterLogEventsCommand)
    .callsFake((q: { startTime?: number }) => ({
      events:
        tickAt !== undefined && tickAt >= (q.startTime ?? 0)
          ? [{ message: JSON.stringify({ v: 1, kind: "tick", healthy: true, failed: [] }), ingestionTime: tickAt }]
          : [],
    }));
  return {
    now: NOW,
    hub: HUB,
    home_region: HOME,
    mgmt_account: null,
    config: GENESIS,
    accounts: [{ account: HUB, regions: [HOME] }],
    clusters: [],
    ports: {
      iam: () => iam,
      ec2: () => null,
      eks: () => null,
      organizations: () => null,
      k8s: async () => null as never,
    },
    logs,
    ledger: null,
    a17Path: async () => null,
    profile: w.profile,
  };
}

const codes = (s: readonly SelfSignal[]) => s.map((x) => `${x.code}${x.subject === undefined ? "" : `:${x.subject}`}`);

describe("Defend's self checks while its stacks are being created", () => {
  it("the first full run, 13 minutes after A17 created the verifier, member stack absent and no tick: attention, nothing critical", async () => {
    const r = await runDefendChecks(
      input({ roles: {}, ticked: false, verifierAt: NOW - 13 * 60_000, profile: "full" }),
    );
    expect(codes(r.signals)).toEqual(["DEFEND_DEPLOYING:defend.deploy"]);
    expect(r.signals[0]?.facts).toEqual({ roles_waiting: 2, verifier_waiting: true });
    expect(r.deploying?.roles_waiting.map((x) => x.role)).toEqual(["Wardensec-Defend-Act", "Wardensec-Defend-K8s"]);
    expect(r.receipts.find((x) => x.code === "DEFEND_DEPLOYING")?.status).toBe("complete");
    // The confirmation topic is not read while Defend is being deployed: a finding of it held open is not resolved.
    expect(r.receipts.find((x) => x.code === "DEFEND_CONFIRM_UNSUBSCRIBED")?.status).toBe("unobserved");
    // The estate checks still ran and still say what they read; only their absences wait for the deployment.
    expect(r.receipts.find((x) => x.code === "DEFEND_DRIFT")).toBeDefined();
  });

  it("the hourly check with both stacks standing and the verifier ticking: no Defend code at all", async () => {
    const got: string[] = [];
    const r = await runDefendChecks(
      input({
        roles: { "Wardensec-Defend-Act": ONLY_VERIFIER, "Wardensec-Defend-K8s": ONLY_VERIFIER },
        ticked: true,
        verifierAt: NOW - 75 * 60_000,
        profile: "log",
        getRoles: got,
      }),
    );
    expect(codes(r.signals)).toEqual([]);
    expect(r.deploying).toBeNull();
    // The hourly check's light read: the verifier's CreateDate, then one GetRole per role a stack creates.
    expect(got.sort()).toEqual(["Wardensec-Defend-Act", "Wardensec-Defend-K8s", "Wardensec-Defend-Verifier"]);
    expect(r.receipts.find((x) => x.code === "DEFEND_DEPLOYING")?.status).toBe("complete");
  });

  it("the hourly check with the verifier up but A17b not done yet: still being deployed", async () => {
    const r = await runDefendChecks(input({ roles: {}, ticked: true, verifierAt: NOW - 30 * 60_000, profile: "log" }));
    expect(codes(r.signals)).toEqual(["DEFEND_DEPLOYING:defend.deploy"]);
    expect(r.signals[0]?.facts).toEqual({ roles_waiting: 2, verifier_waiting: false });
  });

  it("a role that is there and trusts more than the verifier is drift even while deploying", async () => {
    const r = await runDefendChecks(
      input({ roles: { "Wardensec-Defend-Act": WIDE }, ticked: false, verifierAt: NOW - 10 * 60_000, profile: "full" }),
    );
    expect(codes(r.signals).sort()).toEqual([
      "DEFEND_DEPLOYING:defend.deploy",
      "DEFEND_DRIFT:trust:Wardensec-Defend-Act",
    ]);
  });

  it("past the window an absent role is drift and a silent verifier is silent again", async () => {
    const r = await runDefendChecks(
      input({ roles: {}, ticked: false, verifierAt: NOW - DEFEND_DEPLOY_WINDOW_MS - 60_000, profile: "full" }),
    );
    expect(codes(r.signals).sort()).toEqual([
      "DEFEND_DRIFT:trust:Wardensec-Defend-Act",
      "DEFEND_DRIFT:trust:Wardensec-Defend-K8s",
      "DEFEND_VERIFIER_SILENT:defend.tick",
    ]);
    expect(r.deploying).toBeNull();
  });

  it("a verifier that ticked after the deployment and then went silent is silent, inside the window too", async () => {
    // Created 100 minutes ago, ticked at minute 20, silent since: the hour's read finds nothing, the read back to the
    // deployment's start does.
    const r = await runDefendChecks(
      input({
        roles: { "Wardensec-Defend-Act": ONLY_VERIFIER, "Wardensec-Defend-K8s": ONLY_VERIFIER },
        ticked: false,
        tickAt: NOW - 80 * 60_000,
        verifierAt: NOW - 100 * 60_000,
        profile: "full",
      }),
    );
    expect(codes(r.signals)).toEqual(["DEFEND_VERIFIER_SILENT:defend.tick"]);
    expect(r.deploying).toBeNull();
  });

  it("the hourly check past the window with a role still absent: drift, not clean until the daily run", async () => {
    const r = await runDefendChecks(
      input({ roles: {}, ticked: true, verifierAt: NOW - DEFEND_DEPLOY_WINDOW_MS - 60 * 60_000, profile: "log" }),
    );
    expect(codes(r.signals).sort()).toEqual([
      "DEFEND_DRIFT:trust:Wardensec-Defend-Act",
      "DEFEND_DRIFT:trust:Wardensec-Defend-K8s",
    ]);
    expect(r.signals[0]?.facts).toEqual({ present: false, trusts_only_verifier: false });
  });

  it("the hourly check long after the deployment reads no Defend role at all", async () => {
    const got: string[] = [];
    const r = await runDefendChecks(
      input({ roles: {}, ticked: true, verifierAt: NOW - 30 * 86_400_000, profile: "log", getRoles: got }),
    );
    expect(codes(r.signals)).toEqual([]);
    expect(got).toEqual(["Wardensec-Defend-Verifier"]);
  });

  it("no verifier role yet: the hub's own role dates the install, so the run before A17's stack is held", async () => {
    const r = await runDefendChecks({
      ...input({ roles: {}, ticked: false, verifierAt: null, profile: "full" }),
      ports: {
        iam: () => {
          const iam = new IAMClient({ region: HOME });
          mockClient(iam)
            .on(GetAccountAuthorizationDetailsCommand)
            .resolves({
              IsTruncated: false,
              RoleDetailList: [
                {
                  RoleName: "Wardensec-Hub-ReadOnly",
                  RoleId: "AROAHUB",
                  Path: "/",
                  CreateDate: new Date(NOW - 40 * 60_000),
                },
              ],
              UserDetailList: [],
            });
          return iam;
        },
        ec2: () => null,
        eks: () => null,
        organizations: () => null,
        k8s: async () => null as never,
      },
    });
    expect(codes(r.signals)).toEqual(["DEFEND_DEPLOYING:defend.deploy"]);
  });

  it("no record of when Defend came on: nothing is held, as before", async () => {
    const r = await runDefendChecks(input({ roles: {}, ticked: false, verifierAt: null, profile: "full" }));
    expect(codes(r.signals)).toContain("DEFEND_VERIFIER_SILENT:defend.tick");
    expect(codes(r.signals)).not.toContain("DEFEND_DEPLOYING:defend.deploy");
  });

  it("a later defend.enable is timed by its own effect, not by the verifier role's old date", async () => {
    const w = input({ roles: {}, ticked: false, verifierAt: NOW - 30 * 86_400_000, profile: "full" });
    const r = await runDefendChecks({
      ...w,
      config: { ...GENESIS, source: "record", by: "a".repeat(64), since_ms: NOW - 20 * 60_000 },
    });
    expect(codes(r.signals)).toEqual(["DEFEND_DEPLOYING:defend.deploy"]);
  });
});

describe("defendDeploying", () => {
  const role = { account: HUB, role: "Wardensec-Defend-Act" as const };
  it("is null when every piece stands, when a read is unknown, and outside the window", () => {
    expect(
      defendDeploying({ now: NOW, on_since_ms: NOW, roles: [{ ...role, present: true }], verifier_ticked: true }),
    ).toBeNull();
    expect(
      defendDeploying({ now: NOW, on_since_ms: NOW, roles: [{ ...role, present: null }], verifier_ticked: null }),
    ).toBeNull();
    expect(
      defendDeploying({ now: NOW, on_since_ms: null, roles: [{ ...role, present: false }], verifier_ticked: false }),
    ).toBeNull();
    expect(
      defendDeploying({
        now: NOW,
        on_since_ms: NOW + 60 * 60_000,
        roles: [{ ...role, present: false }],
        verifier_ticked: false,
      }),
    ).toBeNull();
  });
});
