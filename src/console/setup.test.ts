import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import { createObsLogger } from "../log.js";
import {
  type ApprovalQuorum,
  type ConsoleProvider,
  NO_OPERATORS,
  type OperatorsFile,
  SOLO_APPROVALS,
} from "../model/config.js";
import { NOT_PUSHED } from "../model/ledger.js";
import { DASH_RUN_ID, dashboardInput } from "../render/__fixtures__/dashboard.js";
import { DashboardInput } from "../render/dashboard-types.js";
import { testAuthenticator } from "../signer/__fixtures__/browser.js";
import type { PostRecord } from "../state/s3.js";
import { stubVerifier } from "./__fixtures__/signing.js";
import { IntentSigner } from "./intent.js";
import { ALB_NAME, loadedConfig, NOW, OP_A, OP_B, VIEWER } from "./pages/__fixtures__/console.js";
import { type SetupRow, setupRows } from "./setup.js";
import type { ConsoleStore } from "./store.js";
import type { ConsoleRole, KubeReads, RequestContext } from "./types.js";

interface World {
  provider?: ConsoleProvider;
  role?: ConsoleRole;
  email?: string;
  operators?: OperatorsFile;
  dashboard?: () => Promise<DashboardInput | null>;
  post?: () => Promise<PostRecord | null>;
  kube?: KubeReads;
}

const BOARD = DashboardInput.parse(dashboardInput());
const credential = (email: string) => testAuthenticator(email, "sign.wardensec.example.com").credential;

// The operators file as the loader hands it over: the product's default quorum unless a test names another.
function file(
  operators: OperatorsFile["operators"],
  viewers: string[] = [],
  approvals: ApprovalQuorum = SOLO_APPROVALS,
): OperatorsFile {
  return { viewers, operators, admins: [], approvals: { ...approvals } };
}

function postRecord(pushStatus: PostRecord["push_status"]): PostRecord {
  return {
    run_id: DASH_RUN_ID,
    instance_id: "wardensec",
    posted_at: "2026-09-10T06:04:30Z",
    push_status: pushStatus,
    digest_sha256: "0".repeat(64),
    attempts: 1,
    payloads: 2,
    push:
      pushStatus === NOT_PUSHED
        ? { configured: [], delivered: 0, refused: 0, failed: 0, skipped: 3 }
        : { configured: ["slack"], delivered: 1, refused: 0, failed: 0, skipped: 2 },
  };
}

function denied(): Error {
  return Object.assign(new Error("Access Denied"), { name: "AccessDenied", $metadata: { httpStatusCode: 403 } });
}

const cron: KubeReads = {
  cronJob: () => Promise.resolve({ schedule: "0 6 * * *", suspend: false, lastScheduleTime: null }),
  activeJobs: () => Promise.resolve([]),
};

// fixtures: the CronJob read as it goes when it goes badly, and a board from this morning rather than the fixture's,
// which NOW (12 Sep 2026, 10:00 UTC) leaves a day and a half overdue on a daily schedule.
const kubeWith = (cronJob: KubeReads["cronJob"]): KubeReads => ({ cronJob, activeJobs: () => Promise.resolve([]) });
const schedule = (over: { schedule?: string; suspend?: boolean }): KubeReads =>
  kubeWith(() =>
    Promise.resolve({ schedule: over.schedule ?? "0 6 * * *", suspend: over.suspend ?? false, lastScheduleTime: null }),
  );
const CURRENT_BOARD = DashboardInput.parse({
  ...dashboardInput(),
  run: { ...dashboardInput().run, finished: "2026-09-12T06:04:10Z" },
});
const current = () => Promise.resolve(CURRENT_BOARD);

function ctxOf(w: World = {}): RequestContext {
  const provider = w.provider ?? "alb-cognito";
  const operators = w.operators ?? file([{ email: OP_A, credentials: [] }], [VIEWER]);
  const store = {
    dashboard: w.dashboard ?? (() => Promise.resolve(BOARD)),
    state: { getPost: w.post ?? (() => Promise.resolve(postRecord(200))) },
    // S5 and S6 count the passkeys that can sign this run, which is the file's plus the credential ledger's. This
    // world has no ledger, so the resolved set is the file itself.
    operators: () => Promise.resolve(operators),
  } as unknown as ConsoleStore;
  return {
    req: { method: "GET", path: "/setup", query: new URLSearchParams(), headers: {}, form: null },
    identity: { key: "cognito:7d3b8e2a-1c4f-4a6b-9d8e-2f1a3b4c5d6e", email: w.email ?? OP_A },
    role: w.role ?? "keeper",
    nonce: "bm9uY2U=",
    now: NOW,
    deps: {
      config: loadedConfig(operators, undefined, provider),
      operators,
      store,
      identity: stubVerifier(provider),
      intents: new IntentSigner(Buffer.alloc(32, 3)),
      log: createObsLogger({ level: "silent" }),
      clock: () => NOW,
      newDecisionId: () => "D-01J9Q7ZZZZZZZZZZZZZZZZZZZZ",
      newEnrolmentId: () => "E-01J9Q7ZZZZZZZZZZZZZZZZZZZZ",
      ...(w.kube === undefined ? {} : { kube: w.kube }),
    },
    params: {},
  };
}

async function row(w: World, id: SetupRow["id"]): Promise<SetupRow | undefined> {
  return (await setupRows(ctxOf(w))).find((r) => r.id === id);
}

describe("setup rows S1-S6", () => {
  it("S1 names the sign-in each provider gives, and links sign-out only where it exists", async () => {
    expect(await row({}, "S1")).toEqual({
      id: "S1",
      title: "Sign-in",
      ok: true,
      text: `You signed in through Warden's AWS sign-in (load balancer ${ALB_NAME}).`,
      link: { href: "/signout", label: "Sign out" },
    });
    // The Cloudflare Access sign-in row is gone with the provider.
  });

  // the role is the roster's, so the row names keeper or reader and no file.
  it("S2 says whether this person can decide", async () => {
    expect(await row({}, "S2")).toMatchObject({
      ok: true,
      text: "You are an approver.",
    });
    expect(await row({ role: "viewer", email: VIEWER }, "S2")).toMatchObject({
      ok: false,
      text: "You can read but not approve: an approver let you read this console. Ask an approver if you need to approve changes.",
    });
  });

  it("S3 in place, with no record yet, on AccessDenied, and on any other failure", async () => {
    expect(await row({}, "S3")).toMatchObject({ ok: true, text: "The console can read Warden's record." });
    const missing = { dashboard: () => Promise.resolve(null) };
    expect(await row({ ...missing, kube: cron }, "S3")).toMatchObject({
      ok: false,
      text: "No run has written a record yet. The next scheduled scan starts at 13 Sep 2026, 06:00 UTC.",
    });
    expect(await row(missing, "S3")).toMatchObject({
      ok: false,
      text: "No run has written a record yet. This console has no Kubernetes reader, so it cannot say when the next scan starts.",
    });
    const accessDenied = {
      ok: false,
      text: "The console's AWS role cannot read the state bucket. That is part of the install, not a setting: the install's own recovery puts it back.",
    };
    expect(await row({ dashboard: () => Promise.reject(denied()) }, "S3")).toMatchObject(accessDenied);
    const forbidden = Object.assign(new Error("Forbidden"), { name: "Forbidden", $metadata: { httpStatusCode: 403 } });
    expect(await row({ dashboard: () => Promise.reject(forbidden) }, "S3")).toMatchObject(accessDenied);
    expect(await row({ dashboard: () => Promise.reject(new Error("socket hang up")) }, "S3")).toMatchObject({
      ok: false,
      text: "The console could not read Warden's record because the setup request failed. Reload Install to try again.",
    });
    expect(await row({ dashboard: () => Promise.reject(denied()) }, "S4")).toMatchObject({
      ok: false,
      text: "The last run cannot be checked until the console can read Warden's record.",
    });
  });

  // liveStatus nulls nextAt for four reasons and only one of them is "there is no next run". S3 must not answer all
  // four with "The next scheduled run writes one" — told to a first-time installer whose CronJob is suspended, that
  // is a promise about a run nobody has scheduled, on the row they are refreshing while they wait for it.
  it("S3 names which of the four no-time states it is in, and never promises a run on a parked schedule", async () => {
    const missing = { dashboard: () => Promise.resolve(null) };
    const text = async (kube: KubeReads | undefined): Promise<string> =>
      (await row(kube === undefined ? missing : { ...missing, kube }, "S3"))?.text ?? "";

    expect(await text(schedule({ suspend: true }))).toBe(
      "No run has written a record yet. The scan schedule 0 6 * * * is suspended, so no scan is scheduled to write one.",
    );
    expect(await text(kubeWith(() => Promise.resolve(null)))).toBe(
      "No run has written a record yet. There is no CronJob named wardensec in the wardensec namespace, so no scan is scheduled to write one.",
    );
    expect(await text(kubeWith(() => Promise.reject(new Error("timeout"))))).toBe(
      "No run has written a record yet. The console could not read the scan schedule, so it cannot say when the next scan starts. The result is incomplete. Check the scan interval in Settings.",
    );
    expect(await text(schedule({ schedule: "@yearly on a Tuesday" }))).toBe(
      "No run has written a record yet. The wardensec CronJob runs on @yearly on a Tuesday, which this console cannot read as a schedule, so it cannot say when the next scan is due.",
    );
    // Not one of them says a run is coming.
    for (const kube of [
      schedule({ suspend: true }),
      kubeWith(() => Promise.resolve(null)),
      kubeWith(() => Promise.reject(new Error("timeout"))),
      schedule({ schedule: "@yearly on a Tuesday" }),
    ]) {
      expect(await text(kube)).not.toContain("The next scheduled scan starts at");
    }
    // And S3 and S7 agree about the state: neither is in place, and both name the same schedule.
    const suspended = { ...missing, kube: schedule({ suspend: true }) };
    expect(await row(suspended, "S3")).toMatchObject({ ok: false });
    expect((await row(suspended, "S7"))?.text).toContain("0 6 * * * is suspended");
  });

  it("S4 reads the last run's post record", async () => {
    expect(await row({}, "S4")).toMatchObject({
      ok: true,
      text: "The last run finished at 10 Sep 2026, 06:04 UTC and pushed to slack.",
    });
    expect(await row({ post: () => Promise.resolve(postRecord(500)) }, "S4")).toMatchObject({
      ok: false,
      text: "The last run did not push: its destination answered HTTP 500.",
    });
    expect(await row({ post: () => Promise.resolve(postRecord("NOT_IN_CHANNEL")) }, "S4")).toMatchObject({
      ok: false,
      text: "The last run did not push: its destination answered NOT_IN_CHANNEL.",
    });
    expect(await row({ post: () => Promise.resolve(null) }, "S4")).toMatchObject({
      ok: false,
      text: "The last run finished at 10 Sep 2026, 06:04 UTC and left no post record, so it did not push anywhere.",
    });
    expect(await row({ post: () => Promise.reject(new Error("throttled")) }, "S4")).toMatchObject({
      ok: false,
      text: "The last run finished at 10 Sep 2026, 06:04 UTC, but its post record could not be read just now. The run result request failed. Reload Runs.",
    });
    expect(await row({ dashboard: () => Promise.resolve(null) }, "S4")).toMatchObject({
      ok: false,
      text: "No run has finished yet, so there is nothing to report here.",
    });
  });

  // Console-only is this build's default and a supported end state. The run answers NOT_PUSHED (204), persist.ts
  // records it as SKIPPED and not a failed post, and this row has to agree — one assertion is what keeps the
  // recommended configuration from rendering red on the console's own front page for ever.
  it("S4 calls a console-only run finished, not failed, when the sink answered NOT_PUSHED", async () => {
    expect(await row({ post: () => Promise.resolve(postRecord(NOT_PUSHED)) }, "S4")).toMatchObject({
      ok: true,
      text: "The last run finished at 10 Sep 2026, 06:04 UTC and its notification passed the install service. The run itself is not pushed: Slack, webhooks and e-mail are channels signed in Settings › Alerts, and what each was sent is in the run records. The run is on the board, in the state bucket and in the run records.",
    });
  });

  // A quiet run (the log profile's hours, or digest.quiet_posts signed) writes its notification without a gate.
  it("S4 says a run with nothing to itemise was written, not sent, never that it passed the install service", async () => {
    const { push: _push, ...quiet } = postRecord(NOT_PUSHED);
    const r = await row({ post: () => Promise.resolve(quiet) }, "S4");
    expect(r).toMatchObject({
      ok: true,
      text: "The last run finished at 10 Sep 2026, 06:04 UTC with nothing to itemise, so its notification was written, not sent. Slack, webhooks and e-mail are channels signed in Settings › Alerts, and what each was sent is in the run records. The run is on the board, in the state bucket and in the run records.",
    });
  });

  it("S5 with no passkey and with one, and no S5 for a viewer", async () => {
    expect(await row({}, "S5")).toEqual({
      id: "S5",
      title: "Your passkeys",
      ok: false,
      text: "You cannot sign decisions yet. Register this device on Passkeys: the passkey is recorded when the registration finishes, and it can sign from the next run.",
      link: { href: "/passkeys", label: "Passkeys" },
    });
    const one: OperatorsFile = file([{ email: OP_A, credentials: [credential(OP_A)] }], [VIEWER]);
    expect(await row({ operators: one }, "S5")).toMatchObject({
      ok: true,
      text: "You can sign decisions with 1 passkey.",
    });
    const viewer = await setupRows(ctxOf({ role: "viewer", email: VIEWER, operators: one }));
    expect(viewer.map((r) => r.id)).toEqual(["S1", "S2", "S3", "S4", "S6", "S7"]);
  });

  it("S6 counts who can sign, reads a single operator as satisfied, and never asks for a second", async () => {
    expect(await row({}, "S6")).toMatchObject({
      ok: false,
      text: "Nobody can sign on the older record of decisions. Approvers sign changes on the Ledger page.",
    });
    const solo: OperatorsFile = file([
      { email: OP_A, credentials: [credential(OP_A)] },
      { email: OP_B, credentials: [] },
    ]);
    expect(await row({ operators: solo }, "S6")).toEqual({
      id: "S6",
      title: "Who can sign",
      ok: true,
      text: "1 approver can sign decisions.",
    });
    const pair: OperatorsFile = file([
      { email: OP_A, credentials: [credential(OP_A)] },
      { email: OP_B, credentials: [credential(OP_B)] },
    ]);
    expect(await row({ operators: pair }, "S6")).toMatchObject({ ok: true, text: "2 approvers can sign decisions." });
    for (const operators of [solo, pair, NO_OPERATORS]) {
      for (const r of await setupRows(ctxOf({ operators }))) expect(r.text).not.toMatch(/second/i);
    }
  });

  it("S6 counts only passkeys that can verify a signature, so its number and its sentence agree", async () => {
    // A P-384 key registered as ES256: base64 the schema accepts, and one no signature verifies against
    // (publicKeyFor). An operator holding only that one has a credential and cannot sign.
    const unusable = {
      id: "Z".repeat(22),
      alg: -7 as const,
      public_key: generateKeyPairSync("ec", { namedCurve: "P-384" })
        .publicKey.export({ type: "spki", format: "der" })
        .toString("base64"),
      added: "2026-09-12",
    };
    const onlyUnusable: OperatorsFile = file([{ email: OP_A, credentials: [unusable] }]);
    expect(await row({ operators: onlyUnusable }, "S6")).toMatchObject({
      ok: false,
      text: "Nobody can sign on the older record of decisions. Approvers sign changes on the Ledger page.",
    });
    // Beside a real signer the row counts one. A quorum above that count holds nothing any more, since nothing reads
    // the decisions it governed.
    const mixed: OperatorsFile = file(
      [
        { email: OP_A, credentials: [credential(OP_A)] },
        { email: OP_B, credentials: [unusable] },
      ],
      [],
      { critical_suppress: 2, accept_class: 1, overlay: 2 },
    );
    expect(await row({ operators: mixed }, "S6")).toMatchObject({ ok: true, text: "1 approver can sign decisions." });
  });
});

// The row that did not exist: /setup read "6 of 6 in place" on a console that could not read its own schedule, and said
// nothing at all about a suspended one. Every branch below was previously the same shade of nothing.
describe("S7, the schedule", () => {
  it("is in place only when the schedule reads, is not suspended, and the run it promises has arrived", async () => {
    expect(await row({ kube: cron, dashboard: current }, "S7")).toEqual({
      id: "S7",
      title: "The schedule",
      ok: true,
      text: "Warden scans every day (UTC). The next run starts at 13 Sep 2026, 06:00 UTC.",
    });
  });

  it("is not in place when the CronJob cannot be read, and names the console's Kubernetes role", async () => {
    const failed = await row({ kube: kubeWith(() => Promise.reject(new Error("Forbidden"))) }, "S7");
    expect(failed?.ok).toBe(false);
    expect(failed?.text).toContain("could not read the wardensec CronJob");
    expect(failed?.text).toContain("console-reads in the wardensec namespace");
    expect(failed?.text).toContain("get on cronjobs");

    // No Kubernetes reader at all is the console's own shape, not the operator's mistake, and says so.
    const none = await row({}, "S7");
    expect(none?.ok).toBe(false);
    expect(none?.text).toBe(
      "This console has no Kubernetes reader, so it cannot see the scan schedule or say whether a run is overdue.",
    );
  });

  it("names a suspended schedule, a missing CronJob and a schedule it cannot read as a schedule", async () => {
    expect(await row({ kube: schedule({ suspend: true }) }, "S7")).toMatchObject({
      ok: false,
      text: "The schedule 0 6 * * * is suspended, so no run will start. No signed setting paused it.",
    });
    expect(await row({ kube: kubeWith(() => Promise.resolve(null)) }, "S7")).toMatchObject({
      ok: false,
      text: "There is no CronJob named wardensec in the wardensec namespace, so no run is scheduled.",
    });
    expect(await row({ kube: schedule({ schedule: "every so often" }) }, "S7")).toMatchObject({
      ok: false,
      text: "The wardensec CronJob runs on every so often, which this console cannot read as a schedule, so it cannot say when the next run is due.",
    });
  });

  it("stops calling a board's run done once the run that should have replaced it has not arrived", async () => {
    // The fixture board finished 2026-09-10 06:04; on a daily schedule the run due 2026-09-11 06:00 never came.
    const late = await setupRows(ctxOf({ kube: cron }));
    expect(late.find((r) => r.id === "S7")).toMatchObject({
      ok: false,
      text: "Warden scans every day (UTC) and the next run starts at 13 Sep 2026, 06:00 UTC, but the run that should be current has not arrived.",
    });
    expect(late.find((r) => r.id === "S4")).toMatchObject({
      ok: false,
      text: "The last run finished at 10 Sep 2026, 06:04 UTC and pushed to slack. It is no longer the current run: see the schedule below.",
    });
    // A suspended schedule ages the last run the same way.
    const held = await setupRows(ctxOf({ kube: schedule({ suspend: true }) }));
    expect(held.find((r) => r.id === "S4")?.ok).toBe(false);
    // With the schedule readable and the run current, S4 is in place again and nothing is flagged.
    const ok = await setupRows(ctxOf({ kube: cron, dashboard: current }));
    expect(ok.find((r) => r.id === "S4")).toMatchObject({ ok: true });
    expect(ok.every((r) => r.ok)).toBe(false); // S5 still asks for a passkey in this fixture
    expect(ok.filter((r) => !r.ok).map((r) => r.id)).toEqual(["S5", "S6"]);
  });

  it("never lets a console that cannot read its schedule report every row in place", async () => {
    const rows = await setupRows(ctxOf({ operators: file([{ email: OP_A, credentials: [credential(OP_A)] }], []) }));
    expect(rows.filter((r) => r.ok).length).toBeLessThan(rows.length);
    expect(rows.find((r) => r.id === "S7")?.ok).toBe(false);
  });
});

// These rows are Install › Placement and console now. Nothing the old Setup page said about the Cloudflare Access
// branch, updating the hub stack by hand or the Kubernetes RBAC paragraph is left in any row.
describe("the console's own rows on Install", () => {
  it("say nothing of Cloudflare Access, a hand update of the hub stack or Kubernetes RBAC, for any role", async () => {
    for (const w of [{}, { role: "viewer" as const, email: VIEWER }]) {
      for (const r of await setupRows(ctxOf(w))) {
        for (const gone of [
          /Cloudflare/i,
          /wardensec-iac-deploy/,
          /Update wardensec-hub/i,
          /\bRBAC\b/,
          /INSTALL\.md/,
        ]) {
          expect(`${r.title} ${r.text}`, r.id).not.toMatch(gone);
        }
      }
    }
  });
});
