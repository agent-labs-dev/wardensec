import { describe, expect, it, vi } from "vitest";
import { FoldClock } from "../authority/time.js";
import type { TrailEvent } from "../collectors/aws/trail-event.js";
import type { Finding } from "../model/finding.js";
import { tidFor } from "../model/index.js";
import { keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { ledgerSources, TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS, testLicense } from "../testing/authority-run.js";
import { HOME_REGION, HUB, makeOfflineEstate } from "./__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "./__fixtures__/live-runs.js";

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

// One administrator's session lists the account's IAM in bursts through the day before the install's first signature,
// then the same session enumerates twenty minutes after it and again two hours later. What it did before the first
// signature is history; the burst after it is the first Warden watched: one row at the rule's severity, told once, the
// second told as changed, and nothing told again. The same day with no earlier bursts reads the same. The offline
// estate runs through the production stages, with a ledger whose genesis is the watch start.

const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const TIMEOUT = 600_000;
const ROLE = "ops-admin";
const SESSION = "ops-admin-session";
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
  "ListAccessKeys",
  "ListMFADevices",
  "GetAccountPasswordPolicy",
  "ListVirtualMFADevices",
  "ListUserPolicies",
  "ListAttachedUserPolicies",
  "ListEntitiesForPolicy",
  "ListGroupsForUser",
] as const;

let serial = 0;
const uuid = () => `5b1c2d3e-4f50-4a61-8b72-${(++serial).toString(16).padStart(12, "0")}`;

function call(name: string, at: number): TrailEvent {
  return {
    eventVersion: "1.09",
    eventID: uuid(),
    eventTime: new Date(at).toISOString(),
    eventName: name,
    eventSource: "iam.amazonaws.com",
    awsRegion: HOME_REGION,
    readOnly: true,
    sourceIPAddress: "198.51.100.61",
    userAgent: "aws-cli/2.17.0 md/awscrt#0.20 os/linux",
    recipientAccountId: HUB,
    userIdentity: {
      type: "AssumedRole",
      principalId: `AROAEXAMPLEOPSADMIN1:${SESSION}`,
      arn: `arn:aws:sts::${HUB}:assumed-role/${ROLE}/${SESSION}`,
      accountId: HUB,
      accessKeyId: "ASIAEXAMPLEOPSADMIN1",
      sessionContext: {
        sessionIssuer: {
          type: "Role",
          principalId: "AROAEXAMPLEOPSADMIN1",
          arn: `arn:aws:iam::${HUB}:role/${ROLE}`,
          accountId: HUB,
          userName: ROLE,
        },
        attributes: { creationDate: new Date(at - HOUR).toISOString(), mfaAuthenticated: "true" },
      },
    },
    requestParameters: {},
    responseElements: null,
  } as TrailEvent;
}

// Twenty distinct listings in twenty seconds, starting at `start`, as the benchmark's enumeration makes them.
function burst(start: number): { events: TrailEvent[]; at: string } {
  const events = LISTINGS.map((n, i) => call(n, start + i * 1_000));
  return { events, at: `${(events[0] as TrailEvent).eventTime.slice(0, 19)}Z` };
}

const enumeration = (findings: readonly Finding[]) =>
  findings.filter((f) => f.rule_id === "V-043" && f.facts.check === "ENUMERATION_BURST");
const told = (findings: readonly Finding[]) => ({
  new: enumeration(findings).filter((f) => f.state === "NEW").length,
  changed: enumeration(findings).filter((f) => f.state === "CHANGED").length,
});
const refs = (events: readonly TrailEvent[]) => events.map((e) => tidFor(e.eventID) as string).sort();

async function day(earlier: boolean) {
  const estate = makeOfflineEstate();
  const L = new Ledger(HUB, LIVE_INSTANCE);
  const deps = {
    authority: () => ledgerSources(L, () => ({})),
    authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
    gateAuthority: () => ledgerSources(L, () => ({})),
    gateClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
  };
  const t0 = estate.clock.now();
  // Before the first signature: the session's own listing through the day, the last one the setup work's.
  const before = earlier ? [14 * HOUR, 10 * HOUR, 9 * HOUR, 40 * MIN].map((ago) => burst(t0 - ago)) : [];
  const history = before.flatMap((b) => b.events);
  estate.scenario.history = history;
  const full = await liveRun(estate, 1, { deps });

  L.t = estate.clock.now() + 3 * MIN;
  const genesis = L.t;
  L.genesis([newKey(keeperId(1))], undefined, {
    license: testLicense({ hub: HUB, issued: L.t - DAY, expires: L.t + 300 * DAY, features: ["watch", "defend"] }),
  });
  estate.clock.advance(13 * MIN);
  const start = await liveRun(estate, 2, { deps, again: true, profile: "log" });

  const b1 = burst(genesis + 20 * MIN);
  estate.scenario.history = [...history, ...b1.events];
  estate.clock.advance(genesis + 50 * MIN - estate.clock.now());
  const h1 = await liveRun(estate, 3, { deps, again: true, profile: "log" });

  const b2 = burst(genesis + 140 * MIN);
  estate.scenario.history = [...history, ...b1.events, ...b2.events];
  estate.clock.advance(genesis + 170 * MIN - estate.clock.now());
  const h2 = await liveRun(estate, 4, { deps, again: true, profile: "log" });

  estate.clock.advance(HOUR);
  const h3 = await liveRun(estate, 5, { deps, again: true, profile: "log" });
  return { history, full, start, b1, b2, h1, h2, h3 };
}

describe("an enumeration after the watch start by a session that listed IAM before it", () => {
  it.each([
    ["with bursts before the first signature", true],
    ["with none", false],
  ])(
    "%s: one row told after the first burst, changed after the second, and no third telling",
    async (_, earlier) => {
      const d = await day(earlier);

      // History is shown at INFO and told to no one.
      for (const r of [d.full, d.start]) {
        for (const f of enumeration(r.artifacts.findings)) {
          expect(f.severity.assigned).toBe("info");
          expect(f.facts.before_install).toBe(true);
        }
        expect(told(r.artifacts.findings)).toEqual({ new: 0, changed: 0 });
      }

      const [first] = enumeration(d.h1.artifacts.findings);
      expect(enumeration(d.h1.artifacts.findings)).toHaveLength(1);
      expect(first).toMatchObject({ state: "NEW", severity: { assigned: "medium" } });
      expect(first?.facts).toMatchObject({
        before_install: false,
        last_burst_at: d.b1.at,
        announced_burst_at: d.b1.at,
      });
      expect(first?.evidence.map((e) => e.ref).sort()).toEqual(refs(d.b1.events));
      expect(told(d.h1.artifacts.findings)).toEqual({ new: 1, changed: 0 });

      const [second] = enumeration(d.h2.artifacts.findings);
      expect(enumeration(d.h2.artifacts.findings)).toHaveLength(1);
      expect(second).toMatchObject({ finding_id: first?.finding_id, state: "CHANGED" });
      expect(second?.facts).toMatchObject({ last_burst_at: d.b2.at, announced_burst_at: d.b2.at });
      expect(second?.evidence.map((e) => e.ref).sort()).toEqual(refs(d.b2.events));
      expect(told(d.h2.artifacts.findings)).toEqual({ new: 0, changed: 1 });

      const [third] = enumeration(d.h3.artifacts.findings);
      expect(third).toMatchObject({ finding_id: first?.finding_id, state: "PERSISTING" });
      expect(told(d.h3.artifacts.findings)).toEqual({ new: 0, changed: 0 });
    },
    TIMEOUT,
  );
});
