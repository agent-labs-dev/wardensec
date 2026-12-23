import { describe, expect, it } from "vitest";
import { canaryValues, makeCanaries, syntheticSecrets } from "./canary.js";
import { SWITCH_ROLE_LINK, shannonEntropy, survivingCanaries, sweep, sweepJson, withoutLinks } from "./redact.js";

const SEED = new Uint8Array(32).fill(3);

describe("sweep", () => {
  it("redacts every synthetic secret class with its own detector tag", () => {
    for (const s of syntheticSecrets("feedface")) {
      const r = sweep(`x ${s.value} y`, { packs: ["core", "crypto"] });
      expect(r.text, s.detector).not.toContain(s.value);
      expect(r.counts[s.detector], s.detector).toBeGreaterThanOrEqual(1);
      expect(r.text, s.detector).toContain(`[REDACTED:${s.detector}]`);
    }
  });

  it("keeps digest-shaped identifiers intact", () => {
    const safe = [
      "run 01J9Q3ZK2M7HX8ABCDEFGHJKMN",
      "f/6Yt3Bn9Kq2 e/9Qa2Ttz7abcd t/4b1c9e0a-1234-4abc-8def-0123456789ab",
      "chain 3f9a1c→8c02de · image sha256:ab12…",
      "2026-09-08 06:00Z first seen 2026-09-08T03:12:00Z",
      "https://us-east-1.console.aws.amazon.com/s3/object/wardensec-state-123456789012-abcdefgh?prefix=wardensec/wardensec/findings/01J9Q3ZK2M7HX8ABCDEFGHJKMN.json.gz",
      "https://github.com/example-org/warden/tree/main/runbooks",
      "slack T0ABC123/B0ABC123 pinned · llm 2 calls $0.31 (provider p1)",
      "delta: NEW 3 · CHANGED 1 · RESOLVED 2 · board 41 · 18,422 evidence records",
      "arn:aws:iam::123456789012:role/deployer",
      "ScheduleKeyDeletion on res-0412 · owner ‹team=platform›",
      "every CRIT listed below as an item; all HIGH ids in the overflow block",
    ];
    for (const s of safe) {
      const r = sweep(s, { packs: ["core", "crypto"] });
      expect(r.text, s).toBe(s);
      expect(r.hits, s).toBe(0);
    }
  });

  it("does not run the crypto detectors without the pack", () => {
    const hex = "a".repeat(64);
    expect(sweep(hex).hits).toBe(0);
    expect(sweep(hex, { packs: ["core", "crypto"] }).counts.hex64).toBe(1);
  });

  it("redacts IPs, emails and phone numbers embedded in prose", () => {
    const r = sweep("from 10.1.2.3 and 2001:db8::1 mailed ops@example.com or +1 415-555-0100");
    expect(r.text).toBe("from [REDACTED:ipv4] and [REDACTED:ipv6] mailed [REDACTED:email] or [REDACTED:phone]");
    expect(r.counts).toEqual({ ipv4: 1, ipv6: 1, email: 1, phone: 1 });
  });

  it("keeps the context around a secret key and a presigned parameter", () => {
    const key = "Ab1".repeat(14).slice(0, 40);
    const r = sweep(`aws_secret_access_key=${key} and ?X-Amz-Signature=deadbeef&x=1`);
    expect(r.text).toBe(
      "aws_secret_access_key=[REDACTED:aws_secret_key] and ?X-Amz-Signature=[REDACTED:presigned_url]&x=1",
    );
  });

  it("sweeps keys and values of a JSON document", () => {
    const r = sweepJson({ AKIAEXAMPLE000000001: ["xoxb-123456789012-abcdefghij"], n: 1 });
    expect(r.hits).toBe(2);
    expect(JSON.stringify(r.value)).not.toMatch(/AKIA|xoxb/);
  });

  it("reports surviving canaries and computes entropy", () => {
    const set = makeCanaries(SEED);
    const values = canaryValues(set);
    expect(survivingCanaries(`a ${values[0]} b`, values)).toEqual([values[0]]);
    expect(survivingCanaries("nothing here", values)).toEqual([]);
    expect(shannonEntropy("aaaa")).toBe(0);
    expect(shannonEntropy("abcd")).toBe(2);
  });
});

describe("sweep keep", () => {
  it("leaves a kept detector's matches in place and counts nothing for it; every other detector still runs", () => {
    const text = "key AKIAABCDEFGH01234589 for user@example.com";
    const r = sweep(text, { keep: ["aws_access_key_id"] });
    expect(r.text).toBe("key AKIAABCDEFGH01234589 for [REDACTED:email]");
    expect(r.counts.aws_access_key_id).toBeUndefined();
    expect(r.counts.email).toBe(1);
    expect(sweep(text).counts.aws_access_key_id).toBe(1);
  });
});

describe("withoutLinks", () => {
  it("holds the account out of the link in the Slack-escaped form too, which is what the sink sees", () => {
    const escaped =
      "<https://signin.aws.amazon.com/switchrole?account=123456789012&amp;roleName=wardensec-analyst&amp;displayName=wardensec-analyst|switch role>";
    expect(sweep(withoutLinks(`run · ${escaped}`, [SWITCH_ROLE_LINK])).hits).toBe(0);
    expect(sweep(`run · ${escaped}`).counts.phone).toBe(1);
  });

  const link =
    "<https://signin.aws.amazon.com/switchrole?account=123456789012&roleName=wardensec-analyst&displayName=wardensec-analyst|switch role>";

  it("holds the switch-role link out of a sweep that would otherwise read its account as a phone number", () => {
    expect(sweep(`run · ${link}`).counts.phone).toBe(1);
    expect(sweep(withoutLinks(`run · ${link}`, [SWITCH_ROLE_LINK])).hits).toBe(0);
    expect(sweep(withoutLinks(`run · ${link}`, [link])).hits).toBe(0);
  });

  it("matches the closed shape only: the label, the host and twelve digits", () => {
    const variants = [
      link.replace("|switch role>", "|click here>"),
      link.replace("signin.aws.amazon.com", "signin.aws.amazon.com.evil.test"),
      link.replace("account=123456789012", "account=1234567890123"),
      "<https://signin.aws.amazon.com/switchrole?account=123456789012|switch role>",
    ];
    for (const v of variants) expect(withoutLinks(v, [SWITCH_ROLE_LINK])).toBe(v);
    // Only the account digits leave; the role name stays in the swept text.
    const kept = withoutLinks(`a ${link} b ${link}`, [SWITCH_ROLE_LINK]);
    expect(kept).not.toMatch(/[0-9]{12}/);
    expect(kept).toContain("roleName=");
    // A secret-shaped role name is not shielded by the link's shape.
    const smuggled = link.replace(/roleName=[^&]+/, "roleName=AKIAEXAMPLE000000001");
    // Digits inside the role name are not the account's and stay in the swept text.
    const digits = link.replace(/roleName=[^&]+/, "roleName=AKIA123456789012ABCD");
    expect(withoutLinks(digits, [SWITCH_ROLE_LINK])).toContain("AKIA123456789012ABCD");
    expect(sweep(withoutLinks(`run · ${smuggled}`, [SWITCH_ROLE_LINK])).counts.aws_access_key_id ?? 0).toBeGreaterThan(
      0,
    );
  });

  it("leaves every other byte to the sweep", () => {
    expect(sweep(withoutLinks(`${link} key AKIAEXAMPLE000000001`, [SWITCH_ROLE_LINK])).counts.aws_access_key_id).toBe(
      1,
    );
  });
});
