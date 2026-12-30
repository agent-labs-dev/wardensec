import { describe, expect, it, vi } from "vitest";
import type { TrailEvent } from "../collectors/aws/trail-event.js";
import { ALICE, consoleHarness } from "../console/__fixtures__/signing.js";
import type { Finding } from "../model/finding.js";
import { tidFor } from "../model/index.js";
import { HOME_REGION, HUB, makeOfflineEstate, renderedDigest } from "./__fixtures__/estate.js";
import { liveRun } from "./__fixtures__/live-runs.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// One person's sweep, twice, two hours apart: twelve IAM listings and twelve secrets read within four minutes. The
// hourly checks and the full scan each keep their own board; whichever reads the second sweep first tells it once, as
// changed, on the row that keeps its id, its first sweep and its count, and the console's finding page shows that row.
// Nothing here is hand-made: the offline estate runs through the production stages, and the console reads its bucket.

const MIN = 60_000;
const HOUR = 60 * MIN;
const TIMEOUT = 600_000;
const ROLE = "AWSReservedSSO_Admin_0a1b2c3d4e5f6a7b";
const SESSION = "bench-admin";
const LISTINGS = [
  "GetAccountAuthorizationDetails",
  "ListUsers",
  "ListRoles",
  "ListPolicies",
  "ListGroups",
  "ListAttachedRolePolicies",
  "ListRolePolicies",
  "ListInstanceProfiles",
  "GetAccountSummary",
  "ListAccountAliases",
  "ListOpenIDConnectProviders",
  "ListSAMLProviders",
] as const;

let serial = 0;
const uuid = () => `7d2e3f40-5162-4b73-8c84-${(++serial).toString(16).padStart(12, "0")}`;

function call(name: string, source: string, at: number, secretId?: string): TrailEvent {
  return {
    eventVersion: "1.09",
    eventID: uuid(),
    eventTime: new Date(at).toISOString(),
    eventName: name,
    eventSource: `${source}.amazonaws.com`,
    awsRegion: HOME_REGION,
    readOnly: true,
    sourceIPAddress: "198.51.100.23",
    userAgent: "aws-cli/2.17.0 md/awscrt#0.20 os/linux",
    recipientAccountId: HUB,
    userIdentity: {
      type: "AssumedRole",
      principalId: `AROAEXAMPLESWEEP01:${SESSION}`,
      arn: `arn:aws:sts::${HUB}:assumed-role/${ROLE}/${SESSION}`,
      accountId: HUB,
      accessKeyId: "ASIAEXAMPLESWEEP0001",
      sessionContext: {
        sessionIssuer: {
          type: "Role",
          principalId: "AROAEXAMPLESWEEP01",
          arn: `arn:aws:iam::${HUB}:role/${ROLE}`,
          accountId: HUB,
          userName: ROLE,
        },
        attributes: { creationDate: new Date(at).toISOString(), mfaAuthenticated: "true" },
      },
    },
    requestParameters:
      secretId === undefined
        ? {}
        : { secretId: `arn:aws:secretsmanager:${HOME_REGION}:${HUB}:secret:${secretId}-AbCdEf` },
    responseElements: null,
  } as TrailEvent;
}

// One sweep ending at `end`: the listings in the four minutes before, then twelve fresh secrets.
function sweep(end: number): { events: TrailEvent[]; listings: string; secrets: string } {
  const sweepNo = serial;
  const listings = LISTINGS.map((n, i) => call(n, "iam", end - 4 * MIN + i * 15_000));
  const secrets = Array.from({ length: 12 }, (_, i) =>
    call("GetSecretValue", "secretsmanager", end - (11 - i) * 15_000, `app/${sweepNo}-${i}`),
  );
  const sec = (e: TrailEvent) => `${e.eventTime.slice(0, 19)}Z`;
  return {
    events: [...listings, ...secrets],
    listings: sec(listings[0] as TrailEvent),
    secrets: sec(secrets[0] as TrailEvent),
  };
}

type Rows = Record<"V-018" | "V-043", Finding>;
function rows(findings: readonly Finding[]): Rows {
  const pick = (rule: string, check: (f: Finding) => boolean) => {
    const found = findings.filter((f) => f.rule_id === rule && check(f));
    expect(found, rule).toHaveLength(1);
    return found[0] as Finding;
  };
  return {
    "V-018": pick("V-018", (f) => f.facts.code === "SECRET_BURST"),
    "V-043": pick("V-043", (f) => f.facts.check === "ENUMERATION_BURST"),
  };
}
const burstsOf = (f: Finding) => {
  const { bursts, first_burst_at, last_burst_at } = f.facts;
  return { state: f.state, bursts, first_burst_at, last_burst_at };
};
const told = (findings: readonly Finding[]) => ({
  new: findings.filter((f) => f.state === "NEW").length,
  changed: findings.filter((f) => f.state === "CHANGED").length,
});
const refs = (events: readonly TrailEvent[]) => events.map((e) => tidFor(e.eventID) as string);

async function findingPage(estate: ReturnType<typeof makeOfflineEstate>, fid: string): Promise<string> {
  const h = await consoleHarness([], { bucket: estate.bucket, empty: true, edge: true });
  h.clock.now = new Date(estate.clock.now());
  const page = await h.get(ALICE, `/${fid}`);
  expect(page.status).toBe(200);
  return page.body;
}
const title = (html: string) =>
  html.slice(html.indexOf('class="page-title"'), html.indexOf("</div>", html.indexOf('class="page-title"')));
const cites = (html: string, events: readonly TrailEvent[]) => refs(events).some((r) => html.includes(r));

describe("a repeated sweep read first by either chain, through the production stages", () => {
  it(
    "an hourly check files the first sweep; the full scan, whose read holds only the second, tells it changed once",
    async () => {
      const estate = makeOfflineEstate();
      await liveRun(estate, 1);
      estate.clock.advance(HOUR / 4);
      await liveRun(estate, 2, { again: true, profile: "log" });

      estate.clock.advance(HOUR);
      const b1 = sweep(estate.clock.now() - 20 * MIN);
      estate.scenario.history = b1.events;
      const h1 = await liveRun(estate, 3, { again: true, profile: "log" });
      const filed = rows(h1.artifacts.findings);
      expect([filed["V-018"].state, filed["V-043"].state]).toEqual(["NEW", "NEW"]);

      estate.clock.advance(2 * HOUR);
      const b2 = sweep(estate.clock.now() - 20 * MIN);
      // The full scan's reads, stopped by their page budget, keep only the newest calls: the second sweep.
      estate.scenario.history = b2.events;
      const full = await liveRun(estate, 4, { again: true });
      const repeat = rows(full.artifacts.findings);
      for (const [rule, first, last] of [
        ["V-018", b1.secrets, b2.secrets],
        ["V-043", b1.listings, b2.listings],
      ] as const) {
        expect(repeat[rule]).toMatchObject({ finding_id: filed[rule].finding_id, first_seen: filed[rule].first_seen });
        expect(burstsOf(repeat[rule]), rule).toEqual({
          state: "CHANGED",
          bursts: 2,
          first_burst_at: first,
          last_burst_at: last,
        });
      }
      expect(told(full.artifacts.findings)).toEqual({ new: 0, changed: 2 });
      expect(JSON.stringify(renderedDigest(full).parent)).toContain("0 new today · 2 worse");

      // The next hourly check reads both sweeps: the full scan told the repeat, so it is not told again.
      estate.clock.advance(HOUR);
      estate.scenario.history = [...b1.events, ...b2.events];
      const h2 = await liveRun(estate, 5, { again: true, profile: "log" });
      const after = rows(h2.artifacts.findings);
      for (const rule of ["V-018", "V-043"] as const) {
        expect(burstsOf(after[rule]), rule).toEqual({ ...burstsOf(repeat[rule]), state: "PERSISTING" });
      }
      expect(told(h2.artifacts.findings)).toEqual({ new: 0, changed: 0 });

      // The finding page says what the notice said: the full scan's row, changed, on the second sweep's calls.
      const page = await findingPage(estate, repeat["V-018"].finding_id);
      expect(title(page)).toContain("st-CHANGED");
      expect(cites(page, b2.events)).toBe(true);
    },
    TIMEOUT,
  );

  it(
    "the full scan files the first sweep; an hourly check tells the second changed once, and the page keeps it",
    async () => {
      const estate = makeOfflineEstate();
      await liveRun(estate, 1);
      estate.clock.advance(HOUR / 4);
      await liveRun(estate, 2, { again: true, profile: "log" });

      estate.clock.advance(HOUR);
      const b1 = sweep(estate.clock.now() - 20 * MIN);
      estate.scenario.history = b1.events;
      const full = await liveRun(estate, 3, { again: true });
      const filed = rows(full.artifacts.findings);
      expect([filed["V-018"].state, filed["V-043"].state]).toEqual(["NEW", "NEW"]);

      estate.clock.advance(2 * HOUR);
      const b2 = sweep(estate.clock.now() - 20 * MIN);
      estate.scenario.history = [...b1.events, ...b2.events];
      const h1 = await liveRun(estate, 4, { again: true, profile: "log" });
      const repeat = rows(h1.artifacts.findings);
      for (const [rule, first, last] of [
        ["V-018", b1.secrets, b2.secrets],
        ["V-043", b1.listings, b2.listings],
      ] as const) {
        expect(repeat[rule]).toMatchObject({ finding_id: filed[rule].finding_id, first_seen: filed[rule].first_seen });
        expect(burstsOf(repeat[rule]), rule).toEqual({
          state: "CHANGED",
          bursts: 2,
          first_burst_at: first,
          last_burst_at: last,
        });
      }
      expect(told(h1.artifacts.findings)).toEqual({ new: 0, changed: 2 });
      const told1 = await findingPage(estate, repeat["V-018"].finding_id);
      expect(title(told1)).toContain("st-CHANGED");
      expect(cites(told1, b2.events)).toBe(true);

      // An hour later the next hourly check files the row again on the same sweep: not told, and the page still shows
      // the second sweep's count and calls, open, not the full scan's first-sweep row.
      estate.clock.advance(HOUR);
      const h2 = await liveRun(estate, 5, { again: true, profile: "log" });
      const after = rows(h2.artifacts.findings);
      for (const rule of ["V-018", "V-043"] as const) {
        expect(burstsOf(after[rule]), rule).toEqual({ ...burstsOf(repeat[rule]), state: "PERSISTING" });
      }
      expect(told(h2.artifacts.findings)).toEqual({ new: 0, changed: 0 });
      const later = await findingPage(estate, repeat["V-018"].finding_id);
      expect(title(later)).toContain('<span class="sev-high">High</span>');
      expect(title(later)).not.toMatch(/st-(NEW|CHANGED)/);
      expect(cites(later, b2.events)).toBe(true);
      expect(cites(later, b1.events)).toBe(false);

      // The next full scan reads both sweeps on its own first-sweep row: the hourly check told the repeat.
      estate.clock.advance(HOUR);
      const next = await liveRun(estate, 6, { again: true });
      const kept = rows(next.artifacts.findings);
      for (const rule of ["V-018", "V-043"] as const) {
        expect(burstsOf(kept[rule]), rule).toEqual({ ...burstsOf(repeat[rule]), state: "PERSISTING" });
      }
    },
    TIMEOUT,
  );
});
