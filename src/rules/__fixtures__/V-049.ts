import type { z } from "zod";
import type { RuleFixture } from "../fixtures.js";
import { TITLES } from "../vulns/V-049.js";
import { cellsWith, facts, packageRecord, platformRecord, updateOf, vulnInput } from "./vulns.js";

// V-049 scenario builders and the fixtures/rules/V-049/* files they generate. The run's clock is 2026-09-08T06:00:00Z.
export const RULE_ID = "V-049";
type FixtureInput = z.input<typeof RuleFixture>;
export interface NamedFixture {
  path: string;
  fixture: FixtureInput;
}

const cacheRecord = () => platformRecord({ identity_class: "aws_engine", name: "elasticache/redis", version: "7.1" });
const dbRecord = () => platformRecord({ identity_class: "aws_engine", name: "rds/postgres", version: "16.3" });
const searchRecord = () =>
  platformRecord({ identity_class: "aws_engine", name: "opensearch/opensearch", version: "2.11" });
const hostRecord = () => packageRecord({ resource: "i-0patch0000000001" });

export function pending() {
  const cache = cacheRecord();
  const db = dbRecord();
  const search = searchRecord();
  const host = hostRecord();
  return vulnInput([cache, db, search, host], {
    updates: [
      updateOf(cache, {
        check: "CACHE_SECURITY_UPDATE",
        service: "elasticache",
        severity: "critical",
        recommended_apply_by: "2026-09-01T00:00:00Z",
      }),
      updateOf(db, {
        check: "DB_MAINTENANCE_PENDING",
        action: "system-update",
        forced_apply_date: "2026-12-01T00:00:00Z",
      }),
      updateOf(search, { check: "SEARCH_SOFTWARE_UPDATE", automated_update_date: null }),
      updateOf(host, {
        check: "PATCHES_MISSING",
        patches: 4,
        cves: [facts({ exploited: "wild", strength: "kev", exposure: "internet", power: "admin_or_jewel" }), facts()],
      }),
    ],
  });
}

export function nothingPending() {
  const host = hostRecord();
  return vulnInput([host], { updates: [updateOf(host, { check: "PATCHES_MISSING", patches: 0, cves: [] })] });
}

export const V049_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-049/pos/cache-db-search-and-patches.json",
    fixture: {
      name: "a late critical cache update, a database update, a search update with none scheduled, patches for a listed CVE",
      rule_id: RULE_ID,
      kind: "positive",
      input: pending(),
      expect: {
        findings: 4,
        severities: {
          "check=CACHE_SECURITY_UPDATE": "high",
          "check=DB_MAINTENANCE_PENDING": "low",
          "check=SEARCH_SOFTWARE_UPDATE": "medium",
          "check=PATCHES_MISSING": "high",
        },
        titles: [TITLES.cache, TITLES.db, TITLES.search, TITLES.patches],
        facts: [
          { check: "CACHE_SECURITY_UPDATE", past_apply_by: true, aws_severity: "critical" },
          { check: "PATCHES_MISSING", kev: 1 },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-049/neg/nothing-pending.json",
    fixture: {
      name: "Patch Manager reports no missing patches: nothing",
      rule_id: RULE_ID,
      kind: "negative",
      input: nothingPending(),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-049/empty/no-scanner-result.json",
    fixture: {
      name: "the scanner did not run: every check is unread, nothing is called up to date",
      rule_id: RULE_ID,
      kind: "empty",
      input: { ...vulnInput([]), vulns: undefined },
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
  {
    path: "fixtures/rules/V-049/empty/data-source-denied.json",
    fixture: {
      name: "the data services read was denied: the cache, database and search checks are declared unread",
      rule_id: RULE_ID,
      kind: "empty",
      input: vulnInput([], { updates: [], cells: cellsWith("DENIED", ["data"]) }),
      expect: { findings: 0, unobserved: true },
    },
  },
];
