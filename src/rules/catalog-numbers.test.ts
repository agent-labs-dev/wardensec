import { expect, it } from "vitest";
import { S3_DETAIL_BUCKETS } from "../run/collect.js";
import { SUPPORT_WINDOW_DAYS } from "../vulns/view.js";
import { quantities, quantity } from "./__fixtures__/catalog-mutations.js";
import { catalogClaimFields, catalogMismatches, loadCatalog } from "./catalog.js";
import { CHAIN_WINDOW_S } from "./clauses/V-003.js";
import { MIN_PASSWORD } from "./cognito/V-020.js";
import { SIGNUP_FAILURE_SHARE } from "./cognito/V-020a.js";
import { FRESH_MINUTES } from "./core/V-002.js";
import { BURST_KEYS, BURST_USERS, BURST_WINDOW_S, GRACE_DAYS, MULTI_ACTIVE_KEYS } from "./core/V-004.js";
import { REVERT_WINDOW_MS } from "./core/V-008.js";
import { SWEEP_REGIONS } from "./core/V-017.js";
import * as secret from "./core/V-018.js";
import { NEW_USER_CHAIN_MS } from "./core/V-022.js";
import { HIGH_OVERRUN_STREAK } from "./core/V-025.js";
import { LONG_SESSION_SECONDS } from "./core/V-028.js";
import { SHARED_KEYS } from "./core/V-035.js";
import { ROLE_IDLE_DAYS, USER_IDLE_DAYS } from "./core/V-041.js";
import { BUCKET_MS } from "./core/V-043.js";
import * as sign from "./crypto/V-005.js";
import { RULES } from "./index.js";
import { GUARDED_ACTIONS } from "./posture/V-011a.js";
import { HOP_LIMIT } from "./posture/V-013a.js";
import { ROTATE_DAYS } from "./posture/V-051.js";
import { REFUSED_SIGN_IN_MANY, REFUSED_SIGN_IN_REPEATED } from "./shared/request-titles.js";
import { HOUR_MS } from "./shared/windows.js";
import { DAY_MS } from "./vulns/V-046.js";

const hour = HOUR_MS / 3_600_000;
const minutes = CHAIN_WINDOW_S / 60;
const sessionHours = LONG_SESSION_SECONDS / 3600;
// Singular quantities such as one caller are literal. Rule thresholds use the same constants as the evaluator.
const expected: Record<string, number[]> = {
  "V-025.severity.medium": [HIGH_OVERRUN_STREAK - 1],
  "V-002.checks.trail_delivery": [FRESH_MINUTES],
  "V-003.checks.USER_CHAIN": [minutes],
  "V-003.checks.USER_CHAIN_UNOBSERVED": [minutes],
  "V-004.what": [MULTI_ACTIVE_KEYS - 1],
  "V-004.checks.burst": [BURST_KEYS, BURST_WINDOW_S, BURST_USERS - 1],
  "V-004.checks.multi_active": [MULTI_ACTIVE_KEYS - 1, GRACE_DAYS],
  "V-004.thresholds.burst_window_seconds": [BURST_KEYS],
  "V-008.checks.exposed_then_reverted": [1, REVERT_WINDOW_MS / HOUR_MS],
  "V-022.checks.LOGIN_PROFILE_EXISTING_USER": [NEW_USER_CHAIN_MS / 60_000],
  "V-011a.what": [GUARDED_ACTIONS.length],
  "V-013a.what": [HOP_LIMIT],
  "V-015.what": [S3_DETAIL_BUCKETS],
  "V-041.what": [USER_IDLE_DAYS],
  "V-005.checks.SIGN_VOLUME_SPIKE": [sign.VOLUME_SIGMAS],
  "V-005.checks.SIGN_SPLIT": [1, sign.SPLIT_MIN_PRINCIPALS],
  "V-005.checks.SIGN_REFUSED_BURST": [sign.REFUSED_PER_HOUR, hour],
  "V-005.checks.KEY_ENUMERATION": [sign.ENUM_KEYS, hour],
  "V-017.checks.REGION_SWEEP": [1, SWEEP_REGIONS],
  "V-017a.checks.SHARED_NETWORK_FLEET": [1, 1],
  "V-017a.checks.PORT_SCAN": [1],
  "V-017a.checks.BRUTE_FORCE": [1],
  "V-018.checks.SECRET_READS_REFUSED": [secret.REFUSED_PER_HOUR],
  "V-018.checks.SECRET_SWEEP_NEW": [secret.NEW_PAIRS_PER_HOUR],
  "V-018.checks.SECRET_BURST": [secret.BURST_SECRETS, secret.BURST_MINUTES],
  "V-018.checks.PARAMETER_PATH_DECRYPT": [1],
  "V-018.checks.INSTANCE_SECRET_HARVEST": [secret.HARVEST_CALLS_PER_HOUR],
  "V-020.checks.password_weak": [MIN_PASSWORD],
  "V-020a.thresholds.signup_medium": [SIGNUP_FAILURE_SHARE],
  "V-022.severity.high": [REFUSED_SIGN_IN_MANY],
  "V-022.severity.medium": [REFUSED_SIGN_IN_REPEATED, REFUSED_SIGN_IN_MANY - 1],
  "V-022.severity.low": [1],
  "V-024.checks.SELF_ALARM_PATH_CUT": [1],
  "V-027.checks.DELETE_BURST": [1, 1],
  "V-027.checks.READ_BURST": [1],
  "V-028.what": [sessionHours],
  "V-028.checks.long_admin_session": [sessionHours],
  "V-028.severity.medium": [sessionHours],
  "V-029.checks.ADMISSION_MANAGER_IMPERSONATED": [1],
  "V-029.checks.DENIED_BURST": [1],
  "V-029.checks.DELETE_BURST": [1],
  "V-035.checks.key_shared": [SHARED_KEYS],
  "V-037.checks.origin_writable": [1],
  "V-100.checks.db_zones": [1],
  "V-043.what": [1],
  "V-043.checks.COMPOSITE": [1, BUCKET_MS / HOUR_MS],
  "V-043.checks.ENUMERATION_BURST": [1],
  "V-046.what": [1],
  "V-046.checks.IMAGE_DECLARED_VULNERABLE": [1],
  "V-046.checks.NEW_TODAY": [DAY_MS / (24 * HOUR_MS)],
  "V-048.checks.EKS_SUPPORT": [SUPPORT_WINDOW_DAYS],
  "V-048.checks.ENGINE_SUPPORT": [SUPPORT_WINDOW_DAYS],
  "V-048.checks.RUNTIME_DEPRECATED": [SUPPORT_WINDOW_DAYS],
  "V-051.what": [1],
  "V-051.checks.key_unrotated": [ROTATE_DAYS],
};

const catalog = loadCatalog();
const numbersIn = (text: string) => Array.from(text.matchAll(quantities), ([word]) => quantity(word));
const sentences = catalog.rules.flatMap((row) =>
  Object.entries({ ...catalogClaimFields(row), [`${row.id}.title`]: row.title }),
);

it("accounts for every published quantity at the value used by the rule", () => {
  const actual = Object.fromEntries(
    sentences.map(([id, text]) => [id, numbersIn(text)] as const).filter(([, values]) => values.length),
  );
  expect(actual).toEqual(expected);
  expect(ROLE_IDLE_DAYS).toBe(USER_IDLE_DAYS);
  for (const row of catalog.rules) {
    const rule = RULES.find((r) => r.id === row.id);
    if (!rule) throw new Error(row.id);
    expect(catalogMismatches(rule, row)).toEqual([]);
  }
});

it("detects a change of one to each stated number independently", () => {
  for (const [id, text] of sentences) {
    for (const m of text.matchAll(quantities)) {
      const drift = text.slice(0, m.index) + String(quantity(m[0]) + 1) + text.slice(m.index + m[0].length);
      expect(numbersIn(drift), id).not.toEqual(expected[id]);
    }
  }
  for (const row of catalog.rules) {
    const rule = RULES.find((r) => r.id === row.id);
    if (!rule) throw new Error(row.id);
    for (const [key, t] of Object.entries(row.thresholds)) {
      const drift = { ...row, thresholds: { ...row.thresholds, [key]: { ...t, value: t.value + 1 } } };
      expect(catalogMismatches(rule, drift), `${row.id}.${key}`).toContain("thresholds");
    }
  }
});
