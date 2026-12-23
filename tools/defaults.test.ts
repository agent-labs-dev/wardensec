import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { HISTORY_RELEASES } from "../src/authority/kernel/data/history/index.js";
import {
  POLICY_DEFAULT_WHY,
  POLICY_DEFAULTS,
  POLICY_KEY_TABLE,
  POLICY_KEYS,
  valueSha256,
} from "../src/authority/kernel/policykeys.js";
import type { Json } from "../src/authority/kernel/strictjson.js";
import {
  meetTrust,
  ownTrust,
  resolveTrust,
  type TrustHashes,
  type TrustSet,
  trustDelta,
} from "../src/authority/kernel/trust.js";
import { kernelDefaultPolicy, projectPolicy } from "../src/config/ledger-policy.js";
import { Allowlists, PolicyFile } from "../src/model/config.js";
import { ROOT } from "./manifests.js";

// The policy defaults live in the kernel, kernel/data/defaults.json, and nowhere else. A release may make a default
// louder freely; it may make one quieter only with a reason line in tools/defaults-reasons.json naming the key and the
// quieter value's hash. Even then an install holds the louder value until its keepers sign `release.adopt` (the meet,
// 3.17).

interface Reason {
  readonly key: string;
  readonly after_sha256: string;
  readonly reason: string;
}

const REASONS_FILE = join(ROOT, "tools", "defaults-reasons.json");
const REASON_LINE = /^[^\r\n<>`]{10,200}$/;

function readReasons(text: string): Reason[] {
  const doc = JSON.parse(text) as { version: unknown; reasons: unknown };
  if (doc.version !== 1 || !Array.isArray(doc.reasons)) throw new Error("defaults-reasons.json is malformed");
  return doc.reasons as Reason[];
}

function withDefaults(keys: Readonly<Record<string, Json>>): TrustSet {
  return { ...ownTrust(), defaults: { version: 1, keys: keys as Json } };
}

/** Every key a release makes quieter than `adopted` without a reason line for its exact new value. */
function unreasoned(
  adopted: Readonly<Record<string, Json>>,
  next: Readonly<Record<string, Json>>,
  reasons: readonly Reason[],
): string[] {
  const delta = trustDelta(withDefaults(adopted), withDefaults(next), { adopted: "k", next: "k" });
  return delta.items
    .filter((i) => i.file === "defaults" && i.change === "default_quieter")
    .map((i) => i.subject)
    .filter((key) => {
      const sha = valueSha256(next[key] as Json);
      return !reasons.some((r) => r.key === key && r.after_sha256 === sha && REASON_LINE.test(r.reason));
    });
}

const ROLE = "arn:aws:iam::123456789012:role/gitops-deployer";

describe("the defaults are the kernel's", () => {
  it("the scanner's policy from nothing is the kernel's defaults, and its schemas add none of their own", () => {
    const d = kernelDefaultPolicy();
    expect(d.refused).toEqual([]);
    expect(d.policy).toEqual(PolicyFile.parse({}));
    expect(d.allowlists).toEqual(Allowlists.parse({}));
  });
});

describe("every default says why", () => {
  const file = JSON.parse(readFileSync(join(ROOT, "src", "authority", "kernel", "data", "defaults.json"), "utf8")) as {
    keys: Record<string, unknown>;
    why: Record<string, string>;
  };

  it("holds one plain sentence for every key of the table, and for nothing else", () => {
    expect(Object.keys(file.why).sort()).toEqual([...POLICY_KEYS].sort());
    expect(Object.keys(file.keys).sort()).toEqual([...POLICY_KEYS].sort());
    for (const key of POLICY_KEYS) {
      const w = POLICY_DEFAULT_WHY[key];
      expect(w, key).toBe(file.why[key]);
      expect(w, key).toMatch(/^[A-Z0-9][^\r\n<>`]{8,198}\.$/);
      expect(w, key).not.toMatch(/\. [A-Z]/);
    }
  });

  it("carries the thirty new keys with today's values", () => {
    expect(POLICY_DEFAULTS["scope.accounts"]).toEqual({ mode: "all", accounts: [] });
    expect(POLICY_DEFAULTS["sensors.flowlogs"]).toEqual({ on: false, regions: [], max_gb_per_run: 20 });
    expect(POLICY_DEFAULTS["scan.interval_seconds"]).toBe(86_400);
    expect(POLICY_DEFAULTS["scan.paused"]).toBeNull();
    expect(POLICY_DEFAULTS["budget.api_calls_per_account"]).toBe(25_000);
    expect(POLICY_DEFAULTS["digest.timezone"]).toBe("Etc/UTC");
    expect(POLICY_DEFAULTS["agents.budget.day_usd"]).toBe(1500);
    expect(POLICY_DEFAULTS["agents.proposals"]).toEqual(["suppress", "harden", "lead"]);
  });
});

describe("a release cannot make a default quieter without a reason line", () => {
  const reasons = readReasons(readFileSync(REASONS_FILE, "utf8"));

  it("every reason line is one plain line and names a key of the table", () => {
    for (const r of reasons) {
      expect(Object.hasOwn(POLICY_KEY_TABLE, r.key), r.key).toBe(true);
      expect(r.after_sha256).toMatch(/^[0-9a-f]{64}$/);
      expect(r.reason).toMatch(REASON_LINE);
    }
  });

  it("holds this release's defaults against every archived release's", () => {
    for (const [sha, manifest] of Object.entries(HISTORY_RELEASES)) {
      const trust = (manifest as { trust?: TrustHashes }).trust;
      if (trust === undefined) continue;
      const set = resolveTrust(trust, ownTrust());
      expect(set, sha).not.toBeNull();
      const adopted = ((set as TrustSet).defaults as { keys: Record<string, Json> }).keys;
      expect(unreasoned(adopted, POLICY_DEFAULTS, reasons), sha).toEqual([]);
    }
  });

  it("finds a quieter default with no reason, and only that one", () => {
    const next = {
      ...POLICY_DEFAULTS,
      "digest.min_severity": "critical",
      "allowlists.deployer_principals": [ROLE],
      "rules.packs": ["core", "crypto-signing"],
    };
    expect(unreasoned(POLICY_DEFAULTS, next, []).sort()).toEqual([
      "allowlists.deployer_principals",
      "digest.min_severity",
    ]);
  });

  it("accepts a quieter default with a reason line for its exact value, and no other value", () => {
    const next = { ...POLICY_DEFAULTS, "digest.min_severity": "critical" };
    const reason: Reason = {
      key: "digest.min_severity",
      after_sha256: valueSha256("critical"),
      reason: "Only critical findings reach the digest by default; the rest stay on the board.",
    };
    expect(unreasoned(POLICY_DEFAULTS, next, [reason])).toEqual([]);
    expect(unreasoned(POLICY_DEFAULTS, { ...next, "digest.min_severity": "medium" }, [reason])).toEqual([]);
    expect(unreasoned(POLICY_DEFAULTS, next, [{ ...reason, after_sha256: valueSha256("high") }])).toEqual([
      "digest.min_severity",
    ]);
    expect(unreasoned(POLICY_DEFAULTS, next, [{ ...reason, reason: "ok" }])).toEqual(["digest.min_severity"]);
  });

  it("holds the stricter value until adopted: the meet keeps the adopted default where this release is quieter", () => {
    const adopted = withDefaults(POLICY_DEFAULTS);
    const quieter = withDefaults({
      ...POLICY_DEFAULTS,
      "digest.min_severity": "critical",
      "rules.packs": ["core", "crypto-signing"],
    });
    const meet = meetTrust(adopted, quieter);
    expect(meet).not.toBeNull();
    const defaults = meet?.view.defaults ?? {};
    expect(defaults["digest.min_severity"]).toBe("high");
    expect(defaults["rules.packs"]).toEqual(["core", "crypto-signing"]);
    // And detection reads the held value.
    const p = projectPolicy({}, defaults);
    expect(p.policy.digest.min_severity).toBe("high");
    expect(p.policy.rules.packs).toEqual(["core", "crypto-signing"]);
  });
});
