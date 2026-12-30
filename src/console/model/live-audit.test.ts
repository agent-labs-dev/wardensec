import { describe, expect, it } from "vitest";
import type { FoldState } from "../../authority/kernel/fold.js";
import { REGION_REPAIR_COMMAND, REGIONAL_AUDIT_CAUSES, regionRebuildAction } from "../../install/regional-audit.js";
import { cycleId, isoSeconds, ReceiptTally, serialiseReceipt } from "../../lane/receipt.js";
import { regionClusterScopeHash } from "../../run/scope-policy.js";
import { regionalCoveragePart } from "../pages/coverage.js";
import { commandWords, OPERATOR_SESSION } from "../terminal-command.js";
import { auditScopeHtml, auditStatusHtml, caseEventInPlace } from "../words/live-audit.js";
import { readFailures } from "../words/read-failures.js";
import { liveAudit, readLiveAudit, ruleAudit } from "./live-audit.js";

const NOW = Date.parse("2026-11-27T09:00:00Z");
const ACCOUNT = "111122223333";
const HOME = "us-west-2";
const GLOBAL = "us-east-1";
const SCOPE = {
  status: "folded",
  degraded: null,
  install: { hub_account_id: ACCOUNT },
  genesis: { hub: { home_region: HOME } },
  policy: { "scope.regions": { mode: "only", regions: [HOME, "us-west-1"] } },
} as unknown as FoldState;

function cycle(
  inputs: readonly { region: string; source: string; time?: number; account?: string }[],
  { age = 0, ended = NOW }: { age?: number; ended?: number } = {},
) {
  const started = ended - 20_000;
  const t = new ReceiptTally(cycleId(started, "11111111"), started);
  t.received(inputs.length, age * 1000);
  t.persisted(inputs.length);
  for (const { region, source, time, account } of inputs) {
    t.accepted(account ?? ACCOUNT, region, isoSeconds(time ?? ended - 1_000), source);
  }
  return serialiseReceipt(t.finish(ended));
}

function observed(receipts: readonly string[]) {
  return liveAudit({ now_ms: NOW, latency: [], receipts }, NOW, SCOPE);
}

describe("live input receipts", () => {
  it("requires the source within the rule's watched Regions", () => {
    const result = observed([
      cycle([
        { region: HOME, source: "ec2.amazonaws.com" },
        { region: GLOBAL, source: "signin.amazonaws.com" },
        { region: GLOBAL, source: "iam.amazonaws.com", account: "999988887777" },
        { region: "eu-west-1", source: "ec2.amazonaws.com" },
      ]),
    ]);
    expect(ruleAudit(result, "LR-03")).toMatchObject({ available: false, missing: [GLOBAL] });
    expect(ruleAudit(result, "LR-07")).toMatchObject({ available: false, missing: [GLOBAL, "us-west-1"] });
    expect(result.scopes.map((s) => s.region)).toEqual([GLOBAL, "us-west-1", HOME]);
    expect(ruleAudit(observed([cycle([{ region: GLOBAL, source: "iam.amazonaws.com" }])]), "LR-03").available).toBe(
      true,
    );
  });

  it("date the latest received event independently of an empty cycle", () => {
    const result = observed([
      cycle([]),
      cycle([{ region: GLOBAL, source: "iam.amazonaws.com", time: NOW - 50_000 }], { ended: NOW - 40_000 }),
    ]);
    const date = isoSeconds(NOW - 50_000);
    expect(result.newestEvent).toBe(date);
    expect(auditStatusHtml(result)).toContain(`datetime="${date}"`);
    expect(auditScopeHtml(result)).toContain(`datetime="${date}"`);
    expect(auditScopeHtml(result)).toContain("Live-event reader");
    expect(auditScopeHtml(result)).toContain("us-east-1");
    expect(auditScopeHtml(result)).toContain("Oldest message received: 0 s");
  });

  it("show reader delay and suppress Live for every lane rule", () => {
    const result = observed([cycle([{ region: GLOBAL, source: "iam.amazonaws.com" }], { age: 685 })]);
    expect(auditStatusHtml(result)).toBe("Live-event reader behind by 11 min");
    expect(ruleAudit(result, "LR-03").available).toBe(false);
    expect(ruleAudit(result, "LR-10").available).toBe(false);
    expect(ruleAudit(observed([cycle([], { ended: NOW - 301_000 })]), "LR-03").available).toBe(false);
  });

  it("lists the dated source and oldest message age for Watching", () => {
    const input = [{ region: GLOBAL, source: "iam.amazonaws.com" }];
    const result = observed([cycle(input, { age: 4 }), cycle(input, { ended: NOW + 120_000 })]);
    expect(auditScopeHtml(result)).toContain("iam.amazonaws.com <time");
    expect(auditScopeHtml(result)).toContain("Oldest message received: 4 s");
    expect(auditScopeHtml(result)).toContain("us-west-1 · 111122223333 · No forwarder");
  });

  it("requires a deployment and a dated event and names the failed Region", () => {
    const event = cycle([{ region: "us-west-1", source: "ec2.amazonaws.com" }]);
    const failed = liveAudit(
      {
        now_ms: NOW,
        receipts: [event],
        latency: [],
        regional: [
          {
            region: "us-west-1",
            state: "failed",
            at: isoSeconds(NOW),
            cause: "GATE_DRIFT",
            next_step: "inspect_stack_events",
            stack_id: "arn:aws:cloudformation:us-west-1:111122223333:stack/wardensec-member-audit-us-west-1/1",
          },
        ],
      },
      NOW,
      SCOPE,
    );
    const html = auditScopeHtml(failed);
    expect(html).toContain("us-west-1 · 111122223333 · No forwarder");
    expect(html).toContain("GATE_DRIFT");
    expect(html).not.toContain("us-west-1 · 111122223333 · Receiving");
    expect(html).not.toContain("Open the Region stack in CloudFormation");
  });

  it("keeps the global Region unread when only its IAM route arrives and its own stack failed", () => {
    const receipts = [
      cycle([
        { region: GLOBAL, source: "iam.amazonaws.com" },
        { region: GLOBAL, source: "signin.amazonaws.com" },
      ]),
    ];
    const failed = {
      region: GLOBAL,
      state: "failed" as const,
      at: isoSeconds(NOW),
      cause: "STACK_FAILED",
      next_step: "inspect_stack_events" as const,
      stack_id: null,
    };
    const result = liveAudit({ now_ms: NOW, receipts, latency: [], regional: [failed] }, NOW, SCOPE);
    const html = auditScopeHtml(result);
    expect(html).toContain(`${GLOBAL} · ${ACCOUNT} · Forwarder stack failed (STACK_FAILED)`);
    expect(html).not.toContain(`${GLOBAL} · ${ACCOUNT} · Receiving`);
    // The IAM rules read the core install's route; a rule that reads any other source there does not.
    expect(ruleAudit(result, "LR-03").available).toBe(true);
    expect(ruleAudit(result, "LR-04")).toMatchObject({ available: false });
    expect(ruleAudit(result, "LR-04").missing).toContain(GLOBAL);
  });

  it("names signed forwarding Regions and opt-outs before the first scan", () => {
    const scope = {
      ...SCOPE,
      policy: {},
      genesis: {
        hub: { home_region: HOME },
        params: [
          { stack: "hub", name: "RegionalAuditOptOut", shown: "eu-west-1" },
          { stack: "hub", name: "RegionalAuditRegions", shown: "eu-west-2" },
        ],
      },
    } as unknown as FoldState;
    const html = auditScopeHtml(liveAudit(null, NOW, scope));
    expect(html).toContain(`eu-west-1 · ${ACCOUNT} · Opted out of forwarding`);
    expect(html).toContain(`eu-west-2 · ${ACCOUNT} · No forwarder`);
  });

  it("never calls a silent member-account Region forwarded or covered, and trusts only an event that arrived", () => {
    const MEMBER = "999999999999";
    const scope = {
      ...SCOPE,
      policy: {
        ...SCOPE.policy,
        "scope.accounts": { mode: "only", accounts: [MEMBER] },
        "scope.regions": { mode: "only", regions: [HOME, "eu-west-1", "ap-southeast-2"] },
      },
    } as unknown as FoldState;
    const receipts = [cycle([{ region: "ap-southeast-2", source: "ec2.amazonaws.com", account: MEMBER }])];
    const audit = liveAudit({ now_ms: NOW, latency: [], receipts }, NOW, scope);
    const of = (region: string, account = MEMBER) =>
      audit.regionalSummary.entries.find((row) => row.region === region && row.account === account);
    expect(of("ap-southeast-2")).toMatchObject({ state: "receiving", blindGap: null });
    expect(of("eu-west-1")).toMatchObject({ state: "not_deployed", notDeployedKind: "unverified" });
    // The stack always reaches these two, so one idle account does not take the whole Region out of the count.
    for (const region of [HOME, GLOBAL]) expect(of(region), region).toMatchObject({ state: "deployed_quiet" });
    for (const region of ["eu-west-1", HOME, GLOBAL]) {
      const row = of(region);
      expect(row?.blindGap, region).toContain(MEMBER);
      expect(row?.label, region).not.toContain("Forwarder on");
      expect(row?.blindGap, region).toContain(region);
    }
    // The administrator chooses only the other Regions; `warden refresh` reaches no member account.
    // Install and Settings print this list, so the instruction is asserted there.
    expect(auditScopeHtml(audit)).toMatch(
      new RegExp(`eu-west-1 · ${MEMBER} · No forwarder proven\\. [^<]*MemberRegions and FailedMemberStacks`),
    );
    // An idle hour proves nothing either way: no page may call the Region blind, or offer a command for it.
    for (const region of ["eu-west-1", HOME, GLOBAL]) expect(of(region)?.action, region).toBeNull();
    expect(regionalCoveragePart(audit.regionalSummary)).not.toMatch(/eu-west-1<\/td><td>[^<]*<\/td><td>Covered/);
    // The hub account's own home Region keeps its proof: the reader runs there.
    expect(of(HOME, ACCOUNT)).toMatchObject({ state: "deployed_quiet", blindGap: null });
    // An unread reader stays unread, never missing.
    const unread = liveAudit({ now_ms: NOW, latency: [], receipts: [], laneUnread: true }, NOW, scope);
    expect(
      unread.regionalSummary.entries.filter((row) => row.account === MEMBER).every((row) => row.state === "unread"),
    ).toBe(true);
    // A receipt that could not be read may hold the events: unread, not missing.
    const partial = liveAudit({ now_ms: NOW, latency: [], receipts, receiptsIncomplete: true }, NOW, scope);
    const refused = liveAudit({ now_ms: NOW, latency: [], receipts: [...receipts, "{}"] }, NOW, scope);
    expect(refused.refused).toBe(1);
    for (const read of [partial, refused]) {
      const states = read.regionalSummary.entries
        .filter((row) => row.account === MEMBER)
        .map((row) => [row.region, row.state]);
      expect(Object.fromEntries(states)).toEqual({
        "ap-southeast-2": "receiving",
        "eu-west-1": "unread",
        [HOME]: "deployed_quiet",
        [GLOBAL]: "deployed_quiet",
      });
    }
    expect(regionalCoveragePart(partial.regionalSummary)).toMatch(/eu-west-1<\/td><td>Input receipts could not all/);
  });

  it.each(["000000000000", "999999999999"])("keeps the hub's repair command beside a silent member %s", (member) => {
    const region = "eu-west-1";
    const scope = {
      ...SCOPE,
      policy: {
        ...SCOPE.policy,
        "scope.accounts": { mode: "only", accounts: [member] },
        "scope.regions": { mode: "only", regions: [HOME, region] },
      },
    } as unknown as FoldState;
    const regional = [
      {
        region,
        state: "failed",
        cause: REGIONAL_AUDIT_CAUSES.rulesMissing,
        stack_id: "arn:stack",
        at: isoSeconds(NOW),
      },
    ] as never;
    const html = auditScopeHtml(liveAudit({ now_ms: NOW, latency: [], receipts: [], regional }, NOW, scope));
    expect(html).toContain(commandWords(regionRebuildAction(region), "warden refresh", OPERATOR_SESSION));
  });

  it("gives the reason while the watched Region list is not confirmed", () => {
    const every = { ...SCOPE, install: { hub_account_id: ACCOUNT, generation: 1 }, policy: {} } as unknown as FoldState;
    const row = (account: string) => ({ account, regions: [HOME] });
    const plan = (o: object) => ({ generation: 1, total_accounts: 1, rows: [row(ACCOUNT)], ...o }) as never;
    const scope_hash = regionClusterScopeHash(undefined, undefined);
    const said = (fold: FoldState | null, planned: never) =>
      auditScopeHtml(liveAudit(null, NOW, fold, null, planned)).match(/<p>(The watched Region list [^<]*)<\/p>/)?.[1];
    expect(said(every, plan({ scope_hash }))).toBeUndefined();
    expect(said(every, plan({ scope_hash: "0".repeat(64) }))).toContain("did not use the scope that is signed now");
    expect(said(every, null as never)).toContain("no list of Regions from a finished full scan");
    expect(said(every, plan({ scope_hash, total_accounts: 1201 }))).toBe(
      "The watched Region list is not complete: the last full scan planned 1,201 accounts, and this page has the Regions of 1.",
    );
    const unsigned = { status: "awaiting_genesis", degraded: null } as unknown as FoldState;
    expect(said(unsigned, null as never)).toContain("no scope is signed");
    // A ledger that could not be read is a fault: this sentence alone sends the reader to look.
    for (const fold of [null, { ...every, degraded: { reason: "read" } } as unknown as FoldState])
      expect(said(fold, plan({ scope_hash }))).toBe(readFailures.scope("incomplete"));
  });

  it("distinguishes deployed quiet forwarders from receiving and missing ones", () => {
    const region = "us-west-1";
    const deployment = {
      region,
      at: isoSeconds(NOW),
      state: "deployed" as const,
      cause: null,
      stack_id: "verified",
      next_step: "wait_for_event" as const,
    };
    const read = { now_ms: NOW, receipts: [cycle([])], latency: [], regional: [deployment] };
    expect(auditScopeHtml(liveAudit(read, NOW, SCOPE))).toContain(
      `${region} · ${ACCOUNT} · Forwarder on, no events yet`,
    );
    const receipts = [cycle([{ region, source: "ec2.amazonaws.com" }])];
    expect(auditScopeHtml(liveAudit({ ...read, receipts }, NOW, SCOPE))).toContain(
      `${region} · ${ACCOUNT} · Receiving`,
    );
  });

  it("shows truthful per-Region states, counts, home receipts, and single repair trigger without pointing at missing stacks", () => {
    const regions = [
      "us-east-1",
      "ap-northeast-1",
      "ap-northeast-2",
      "ap-south-1",
      "ap-southeast-1",
      "ap-southeast-2",
      "ca-central-1",
      "eu-central-1",
      "eu-north-1",
      "eu-west-1",
      "eu-west-2",
      "eu-west-3",
      "sa-east-1",
      "us-east-2",
      "us-west-1",
      "us-west-2",
    ];
    const fold = {
      status: "folded",
      degraded: null,
      install: { hub_account_id: ACCOUNT },
      genesis: {
        hub: { home_region: "us-east-1" },
        params: [{ stack: "hub", name: "RegionalAuditRegions", shown: regions.slice(1).join(",") }],
      },
      policy: { "scope.regions": { mode: "only", regions } },
    } as unknown as FoldState;
    const read = {
      now_ms: NOW,
      latency: [],
      receipts: [
        cycle([{ region: "us-east-1", source: "ec2.amazonaws.com", time: NOW - 5 * 60_000 }], {
          ended: NOW - 4 * 60_000,
        }),
      ],
      regional: [
        {
          region: "ap-northeast-1",
          at: isoSeconds(NOW),
          state: "deployed" as const,
          cause: null,
          stack_id: `arn:aws:cloudformation:ap-northeast-1:${ACCOUNT}:stack/wardensec-member-audit-ap-northeast-1/1`,
          next_step: "wait_for_event" as const,
        },
        {
          region: "ap-northeast-2",
          at: isoSeconds(NOW),
          state: "failed" as const,
          cause: REGIONAL_AUDIT_CAUSES.reviewInProgress,
          stack_id: `arn:aws:cloudformation:ap-northeast-2:${ACCOUNT}:stack/wardensec-member-audit-ap-northeast-2/2`,
          next_step: "inspect_stack_events" as const,
        },
        ...regions.slice(3).map((region) => ({
          region,
          at: isoSeconds(NOW),
          state: "failed" as const,
          cause: REGIONAL_AUDIT_CAUSES.absent,
          stack_id: null,
          next_step: "inspect_stack_events" as const,
        })),
      ],
    };
    const audit = liveAudit(read, NOW, fold);
    const html = auditScopeHtml(audit);
    expect(audit.regionalSummary.covered).toBe(2);
    expect(audit.regionalSummary.total).toBe(16);
    expect(audit.regionalSummary.receiving).toEqual(["us-east-1"]);
    expect(audit.regionalSummary.deployed_quiet).toEqual(["ap-northeast-1"]);
    expect(audit.regionalSummary.not_deployed).toHaveLength(14);
    expect(html).toContain("2 of 16 Regions covered; missing:");
    expect(html).toContain(`us-east-1 · ${ACCOUNT} · Receiving · ec2.amazonaws.com`);
    expect(html).not.toContain("Not yet receiving");
    expect(html).toContain(`ap-northeast-1 · ${ACCOUNT} · Forwarder on, no events yet`);
    expect(html).toContain(`ap-northeast-2 · ${ACCOUNT} · Half-made: change set not executed`);
    expect(html).toContain(`ap-south-1 · ${ACCOUNT} · No forwarder`);
    expect(html).toContain(`<code class="mono">${REGION_REPAIR_COMMAND}</code> <button type="button" data-copy`);
    expect(html).not.toContain("Open the Region stack in CloudFormation");
  });

  it("reports read failures as unread instead of collapsing them into missing or quiet", async () => {
    const raw = await readLiveAudit({
      laneReceipts: () => Promise.resolve({ now_ms: NOW, receipts: [], latency: [] }),
      regionalAudit: () => Promise.reject(new Error("AccessDenied")),
    });
    const audit = liveAudit(raw, NOW, SCOPE);
    const west = audit.scopes.find((s) => s.region === "us-west-1");
    expect(west?.status.state).toBe("unread");
    const html = auditScopeHtml(audit);
    expect(html).toContain(`us-west-1 · ${ACCOUNT} · Could not read forwarding status`);
    expect(html).toContain("unread: us-east-1, us-west-1");
    expect(html).not.toContain("us-west-1 · 111122223333 · No forwarder");
    expect(html).not.toContain("Not yet receiving");
  });

  it("reports Receiving with count and time for a live rule with hits in the window and never Not yet receiving", () => {
    const started = NOW - 60_000;
    const tally = new ReceiptTally(cycleId(started, "22222222"), started);
    tally.received(169, 2_000);
    tally.persisted(169);
    tally.accepted(ACCOUNT, HOME, isoSeconds(NOW - 30_000), "ec2.amazonaws.com");
    for (let i = 0; i < 169; i++) tally.hit("LR-11");
    const receipt = serialiseReceipt(tally.finish(NOW - 10_000));
    const audit = liveAudit({ now_ms: NOW, receipts: [receipt], latency: [] }, NOW, SCOPE);
    const lr11 = ruleAudit(audit, "LR-11");
    expect(lr11.receiving).toBe(true);
    expect(lr11.hits).toBe(169);
    expect(lr11.statusText).toContain("Receiving (169 events, last at ");
    expect(lr11.statusText).not.toContain("Not yet receiving");
    const html = auditScopeHtml(audit);
    expect(html).toContain("Receiving (1 event, last at ");
    expect(html).not.toContain("Not yet receiving");
  });

  it("scopes the shared live-audit refresh banner to refreshable Regions and surfaces rebuild actions in mixed estates", () => {
    const fold = {
      status: "folded",
      degraded: null,
      install: { hub_account_id: ACCOUNT },
      genesis: {
        hub: { home_region: "us-east-1" },
        params: [{ stack: "hub", name: "RegionalAuditRegions", shown: "eu-west-1,eu-west-2" }],
      },
      policy: { "scope.regions": { mode: "only", regions: ["us-east-1", "eu-west-1", "eu-west-2"] } },
    } as unknown as FoldState;
    for (const cause of [REGIONAL_AUDIT_CAUSES.rulesMissing, REGIONAL_AUDIT_CAUSES.repairRefused] as const) {
      const read = {
        now_ms: NOW,
        latency: [],
        receipts: [cycle([{ region: "us-east-1", source: "ec2.amazonaws.com", time: NOW - 60_000 }])],
        regional: [
          {
            region: "eu-west-1",
            at: isoSeconds(NOW),
            state: "failed" as const,
            cause,
            stack_id: `arn:aws:cloudformation:eu-west-1:${ACCOUNT}:stack/wardensec-member-audit-eu-west-1/1`,
            next_step: "inspect_stack_events" as const,
          },
          {
            region: "eu-west-2",
            at: isoSeconds(NOW),
            state: "failed" as const,
            cause: REGIONAL_AUDIT_CAUSES.absent,
            stack_id: null,
            next_step: "inspect_stack_events" as const,
          },
        ],
      };
      const html = auditScopeHtml(liveAudit(read, NOW, fold));
      const repairMatch = /<p data-region-repair>[\s\S]*?<\/p>/.exec(html);
      expect(repairMatch?.[0]).toContain("eu-west-2");
      expect(repairMatch?.[0]).not.toContain("eu-west-1");
      expect(repairMatch?.[0]).toContain(
        `<code class="mono">${REGION_REPAIR_COMMAND}</code> <button type="button" data-copy`,
      );
      const rebuildMatch = /<p data-region-rebuild="eu-west-1">[\s\S]*?<\/p>/.exec(html);
      expect(rebuildMatch?.[0]).toContain(
        commandWords(regionRebuildAction("eu-west-1"), REGION_REPAIR_COMMAND, OPERATOR_SESSION),
      );
    }
    const driftedHtml = auditScopeHtml(
      liveAudit(
        {
          now_ms: NOW,
          latency: [],
          receipts: [cycle([{ region: "us-east-1", source: "ec2.amazonaws.com", time: NOW - 60_000 }])],
          regional: [
            {
              region: "eu-west-1",
              at: isoSeconds(NOW),
              state: "failed" as const,
              cause: REGIONAL_AUDIT_CAUSES.drifted,
              stack_id: `arn:aws:cloudformation:eu-west-1:${ACCOUNT}:stack/wardensec-member-audit-eu-west-1/1`,
              next_step: "inspect_stack_events" as const,
            },
          ],
        },
        NOW,
        fold,
      ),
    );
    expect(driftedHtml).toContain(`<code class="mono">${REGION_REPAIR_COMMAND}</code> <button type="button" data-copy`);
    expect(driftedHtml).not.toContain('data-region-rebuild="eu-west-1"');
    expect(driftedHtml).not.toContain("Delete the owned");
  });
});

it.each([true, false])("separates refused receipts from readiness with current cycle %s", (present) => {
  const ok = cycle([{ region: GLOBAL, source: "iam.amazonaws.com" }]);
  const a = observed(present ? ["{}", ok] : ["{}"]);
  expect(a.ready).toBe(present);
  expect(ruleAudit(a, "LR-03").available).toBe(present);
  expect(auditStatusHtml(a)).toContain("1 reader receipt refused");
  expect(auditStatusHtml(a)).not.toContain(". ·");
  expect(auditStatusHtml(a).includes("no usable current cycle")).toBe(!present);
});

it("never says there were no events beside a case that holds one from the last hour", () => {
  const quiet = observed([cycle([])]);
  const silent = "No AWS events in the last hour";
  const line = `<p class="cases-live"><span>${auditStatusHtml(quiet)}</span></p>`;
  expect(line).toContain(silent);
  // A second ahead of the page's clock is an event that just happened; an older one is outside the window.
  for (const age of [-1_000, 0, 5_000, 59 * 60_000]) {
    const at = isoSeconds(NOW - age);
    expect(caseEventInPlace(line, at, NOW), String(age)).toContain(`Last AWS event <time datetime="${at}"`);
    expect(caseEventInPlace(line, at, NOW), String(age)).not.toContain(silent);
    expect(caseEventInPlace(auditScopeHtml(quiet), at, NOW), String(age)).toContain(
      `Last AWS event <time datetime="${at}"`,
    );
    expect(caseEventInPlace(auditScopeHtml(quiet), at, NOW), String(age)).not.toContain(silent);
  }
  for (const at of [null, isoSeconds(NOW - 61 * 60_000)]) {
    expect(caseEventInPlace(line, at, NOW)).toBe(line);
  }
});

it("keeps the home reader and forwarding stack causes with their own recovery", async () => {
  const fail = (name: string) => () => Promise.reject(Object.assign(new Error("opaque"), { name }));
  for (const both of [false, true]) {
    const raw = await readLiveAudit({
      laneReceipts: fail("AccessDenied"),
      regionalAudit: both ? fail("ThrottlingException") : () => Promise.resolve([]),
    });
    const html = auditScopeHtml(liveAudit(raw, NOW, SCOPE));
    const rows = Array.from(html.matchAll(/<p data-region-unread>([^<]+)<\/p>/g), (m) => m[1] ?? "");
    expect(rows.find((row) => row.includes(HOME))).toContain(
      "The console role lacks permission. Check the live-event reader in Health.",
    );
    expect(rows.some((row) => row.includes("lacks permission. Check the regional forwarding stacks."))).toBe(false);
    if (both)
      expect(rows.find((row) => row.includes("us-west-1"))).toContain(
        "The source throttled the request. Check the regional forwarding stacks.",
      );
  }
});
